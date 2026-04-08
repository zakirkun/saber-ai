"""WAFDetector — detect WAF from HTTP responses and suggest bypass strategies."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import structlog

from saber.knowledge.store import KnowledgeStore

logger = structlog.get_logger()

BLOCK_STATUS_CODES = {403, 406, 429, 501, 999}

WAF_BYPASS_WEIGHTS: dict[str, dict[str, float]] = {
    "cloudflare": {"encoding": 0.35, "header": 0.35, "case_variation": 0.35},
    "modsecurity": {"comment": 0.35, "whitespace": 0.35, "case_variation": 0.35},
    "akamai": {"header": 0.25, "verb_tampering": 0.25},
    "aws waf": {"header": 0.25, "chunked_encoding": 0.25},
    "imperva": {"encoding": 0.25, "unicode": 0.25},
}

DEFAULT_BYPASS_STRATEGIES = [
    "URL encoding / double encoding of payload characters",
    "Case variation (e.g., SeLeCt instead of SELECT)",
    "Comment injection (e.g., SEL/**/ECT)",
    "Whitespace alternatives (tabs, newlines, /**/ comments)",
    "HTTP method tampering (POST vs PUT vs PATCH)",
    "Content-Type variation (multipart, JSON, XML)",
    "Chunked Transfer-Encoding",
    "Unicode/UTF-8 encoding bypass",
    "Header injection (X-Forwarded-For, X-Original-URL)",
    "Parameter pollution (duplicate params)",
]


@dataclass
class WAFProfile:
    host: str
    waf_name: str = "Unknown"
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    bypass_strategies: list[str] = field(default_factory=list)
    detected_at_iteration: int = 0


class WAFDetector:
    """Detects WAF presence from HTTP responses and manages bypass strategies."""

    def __init__(self, knowledge: KnowledgeStore | None = None) -> None:
        self._knowledge = knowledge
        self._profiles: dict[str, WAFProfile] = {}
        self._strategy_stats: dict[str, dict[str, int]] = {}

        self._header_sigs: list[dict[str, Any]] = []
        self._body_patterns: list[tuple[re.Pattern[str], str, float]] = []
        self._bypass_db: dict[str, list[str]] = {}

        if knowledge and knowledge.enabled:
            self._header_sigs = knowledge.waf_header_checks()
            for pat_str, waf, conf in knowledge.waf_body_regexes():
                try:
                    self._body_patterns.append((re.compile(pat_str, re.I), waf, conf))
                except re.error:
                    continue

    def detect_from_response(
        self,
        host: str,
        status_code: int,
        headers: dict[str, str] | None = None,
        body_excerpt: str = "",
        iteration: int = 0,
    ) -> WAFProfile | None:
        scores: dict[str, float] = {}
        evidence: list[str] = []

        if status_code in BLOCK_STATUS_CODES:
            scores["Generic WAF"] = scores.get("Generic WAF", 0) + 0.15
            evidence.append(f"Block status code: {status_code}")

        if headers:
            for sig in self._header_sigs:
                header_name = sig.get("header", "").lower()
                pattern = sig.get("pattern", "")
                waf = sig.get("waf", "Unknown")
                conf = float(sig.get("confidence", 0.3))
                for h_name, h_value in headers.items():
                    if h_name.lower() == header_name:
                        if pattern and re.search(pattern, h_value, re.I):
                            scores[waf] = scores.get(waf, 0) + conf
                            evidence.append(f"Header {h_name}: {h_value[:80]} -> {waf}")
                        elif not pattern:
                            scores[waf] = scores.get(waf, 0) + conf * 0.5
                            evidence.append(f"Header {h_name} present -> {waf}")

        body_check = body_excerpt[:3000]
        for pat, waf, conf in self._body_patterns:
            if pat.search(body_check):
                scores[waf] = scores.get(waf, 0) + conf
                evidence.append(f"Body pattern match: {waf}")

        if not scores:
            return None

        best_waf = max(scores, key=scores.get)
        best_score = scores[best_waf]

        if best_score < 0.30:
            return None

        if best_waf == "Generic WAF" and len(scores) > 1:
            del scores["Generic WAF"]
            best_waf = max(scores, key=scores.get)
            best_score = scores[best_waf]

        bypasses = self._get_bypass_strategies(best_waf)

        profile = WAFProfile(
            host=host,
            waf_name=best_waf,
            confidence=min(1.0, best_score),
            evidence=evidence,
            bypass_strategies=bypasses,
            detected_at_iteration=iteration,
        )

        self._merge_profile(host, profile)
        return profile

    def _get_bypass_strategies(self, waf_name: str) -> list[str]:
        waf_lower = waf_name.lower()
        if waf_lower in self._bypass_db:
            return list(self._bypass_db[waf_lower])

        strategies = list(DEFAULT_BYPASS_STRATEGIES)

        weights = WAF_BYPASS_WEIGHTS.get(waf_lower, {})
        if weights:
            weighted = [(s, weights.get(s.split()[0].lower(), 0.1)) for s in strategies]
            weighted.sort(key=lambda x: x[1], reverse=True)
            strategies = [s for s, _ in weighted]

        return strategies[:8]

    def _merge_profile(self, host: str, observed: WAFProfile) -> None:
        existing = self._profiles.get(host)
        if not existing:
            self._profiles[host] = observed
            return

        merged_conf = existing.confidence * 0.55 + observed.confidence * 0.75
        merged_conf = min(1.0, merged_conf)

        if observed.confidence > existing.confidence:
            existing.waf_name = observed.waf_name
        existing.confidence = merged_conf
        existing.evidence = (existing.evidence + observed.evidence)[-20:]
        existing.bypass_strategies = observed.bypass_strategies or existing.bypass_strategies

    def get_profile(self, host: str) -> WAFProfile | None:
        return self._profiles.get(host)

    def record_bypass_result(self, host: str, strategy: str, success: bool) -> None:
        if host not in self._strategy_stats:
            self._strategy_stats[host] = {}
        key = f"{strategy}:{'s' if success else 'f'}"
        self._strategy_stats[host][key] = self._strategy_stats[host].get(key, 0) + 1

    def rank_bypass_strategies(self, host: str) -> list[tuple[str, float]]:
        profile = self._profiles.get(host)
        if not profile:
            return [(s, 0.5) for s in DEFAULT_BYPASS_STRATEGIES[:5]]

        stats = self._strategy_stats.get(host, {})
        scored: list[tuple[str, float]] = []

        waf_weights = WAF_BYPASS_WEIGHTS.get(profile.waf_name.lower(), {})

        for strategy in profile.bypass_strategies:
            base = waf_weights.get(strategy.split()[0].lower(), 0.1)
            s_key = f"{strategy}:s"
            f_key = f"{strategy}:f"
            successes = stats.get(s_key, 0)
            failures = stats.get(f_key, 0)
            total = successes + failures
            if total > 0:
                hist_rate = successes / total
                score = base * 0.3 + hist_rate * 0.7
            else:
                score = base + 0.1
            scored.append((strategy, round(score, 3)))

        scored.sort(key=lambda x: x[1], reverse=True)
        return scored

    def build_waf_bypass_context(self, host: str) -> str:
        profile = self._profiles.get(host)
        if not profile:
            return ""

        ranked = self.rank_bypass_strategies(host)

        lines = [
            f"## WAF Detected: {profile.waf_name} (confidence: {profile.confidence:.0%})",
            f"Host: {host}",
            "Evidence: " + "; ".join(profile.evidence[:5]),
            "",
            "Recommended bypass strategies (ranked):",
        ]
        for i, (strategy, score) in enumerate(ranked[:6], 1):
            lines.append(f"  {i}. {strategy} (score: {score:.2f})")

        return "\n".join(lines)

    def get_all_profiles(self) -> dict[str, WAFProfile]:
        return dict(self._profiles)
