"""AdaptiveLearningEngine — tool performance tracking, strategy learning, and target memory."""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import structlog

from saber.config import SABER_HOME

logger = structlog.get_logger()

LEARNING_DIR = SABER_HOME / "learning"
TARGET_MEMORY_DIR = SABER_HOME / "memory" / "by_target"


@dataclass
class ToolPerformance:
    name: str
    success_count: int = 0
    failure_count: int = 0
    total_duration: float = 0.0
    success_streak: int = 0
    failure_streak: int = 0
    last_used: float = 0.0
    context_scores: dict[str, float] = field(default_factory=dict)

    @property
    def total_uses(self) -> int:
        return self.success_count + self.failure_count

    @property
    def success_rate(self) -> float:
        if self.total_uses == 0:
            return 0.5
        return self.success_count / self.total_uses

    @property
    def avg_duration(self) -> float:
        if self.total_uses == 0:
            return 0.0
        return self.total_duration / self.total_uses

    def effectiveness_score(self, decay_factor: float = 0.95) -> float:
        if self.total_uses == 0:
            return 0.5
        recency = decay_factor ** max(0, time.time() - self.last_used) if self.last_used else 1.0
        recency = max(0.3, min(1.0, recency ** 0.001))
        base = self.success_rate * 0.6 + (1.0 - min(1.0, self.failure_streak * 0.15)) * 0.4
        return base * recency


@dataclass
class StrategyPattern:
    conditions: dict[str, str] = field(default_factory=dict)
    tool_sequence: list[str] = field(default_factory=list)
    success_count: int = 0
    failure_count: int = 0

    @property
    def reliability(self) -> float:
        total = self.success_count + self.failure_count
        if total == 0:
            return 0.5
        return self.success_count / total


@dataclass
class LearnedInsight:
    category: str = ""
    conditions: dict[str, str] = field(default_factory=dict)
    recommendation: str = ""
    confidence: float = 0.5
    source: str = "observation"
    created_at: float = field(default_factory=time.time)


@dataclass
class TargetMemory:
    target: str = ""
    endpoints: list[str] = field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    waf_bypasses: list[str] = field(default_factory=list)
    sensitive_params: list[str] = field(default_factory=list)
    tech_stack: dict[str, str] = field(default_factory=dict)
    auth_endpoints: list[str] = field(default_factory=list)
    updated_at: float = field(default_factory=time.time)


class AdaptiveLearningEngine:
    """Tracks tool performance, learns strategy patterns, and provides recommendations."""

    def __init__(
        self,
        min_observations: int = 3,
        decay_factor: float = 0.95,
    ) -> None:
        self.min_observations = min_observations
        self.decay_factor = decay_factor
        self._tools: dict[str, ToolPerformance] = {}
        self._strategies: list[StrategyPattern] = []
        self._insights: list[LearnedInsight] = []
        self._observations: list[dict[str, Any]] = []
        self._load_state()

    def _state_path(self) -> Path:
        return LEARNING_DIR / "global_learning.json"

    def _load_state(self) -> None:
        path = self._state_path()
        if not path.exists():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            for name, raw in data.get("tools", {}).items():
                self._tools[name] = ToolPerformance(
                    name=name,
                    success_count=raw.get("success_count", 0),
                    failure_count=raw.get("failure_count", 0),
                    total_duration=raw.get("total_duration", 0.0),
                    success_streak=raw.get("success_streak", 0),
                    failure_streak=raw.get("failure_streak", 0),
                    last_used=raw.get("last_used", 0.0),
                    context_scores=raw.get("context_scores", {}),
                )
            for raw in data.get("strategies", []):
                self._strategies.append(StrategyPattern(
                    conditions=raw.get("conditions", {}),
                    tool_sequence=raw.get("tool_sequence", []),
                    success_count=raw.get("success_count", 0),
                    failure_count=raw.get("failure_count", 0),
                ))
            for raw in data.get("insights", []):
                self._insights.append(LearnedInsight(
                    category=raw.get("category", ""),
                    conditions=raw.get("conditions", {}),
                    recommendation=raw.get("recommendation", ""),
                    confidence=raw.get("confidence", 0.5),
                    source=raw.get("source", "loaded"),
                    created_at=raw.get("created_at", 0),
                ))
            logger.info(
                "learning_state_loaded",
                tools=len(self._tools),
                strategies=len(self._strategies),
                insights=len(self._insights),
            )
        except Exception as exc:
            logger.warning("learning_state_load_failed", error=str(exc))

    def save_state(self) -> None:
        path = self._state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        data: dict[str, Any] = {
            "tools": {},
            "strategies": [],
            "insights": [],
        }
        for name, tp in self._tools.items():
            data["tools"][name] = {
                "success_count": tp.success_count,
                "failure_count": tp.failure_count,
                "total_duration": tp.total_duration,
                "success_streak": tp.success_streak,
                "failure_streak": tp.failure_streak,
                "last_used": tp.last_used,
                "context_scores": tp.context_scores,
            }
        for sp in self._strategies:
            data["strategies"].append({
                "conditions": sp.conditions,
                "tool_sequence": sp.tool_sequence,
                "success_count": sp.success_count,
                "failure_count": sp.failure_count,
            })
        for ins in self._insights[-100:]:
            data["insights"].append({
                "category": ins.category,
                "conditions": ins.conditions,
                "recommendation": ins.recommendation,
                "confidence": ins.confidence,
                "source": ins.source,
                "created_at": ins.created_at,
            })
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        logger.info("learning_state_saved", tools=len(self._tools), insights=len(self._insights))

    def record_tool_result(
        self,
        tool_name: str,
        success: bool,
        duration: float = 0.0,
        phase: str = "",
        context_key: str = "",
    ) -> None:
        if tool_name not in self._tools:
            self._tools[tool_name] = ToolPerformance(name=tool_name)
        tp = self._tools[tool_name]

        if success:
            tp.success_count += 1
            tp.success_streak += 1
            tp.failure_streak = 0
        else:
            tp.failure_count += 1
            tp.failure_streak += 1
            tp.success_streak = 0

        tp.total_duration += duration
        tp.last_used = time.time()

        if context_key:
            score = tp.context_scores.get(context_key, 0.5)
            if success:
                tp.context_scores[context_key] = min(1.0, score + 0.1)
            else:
                tp.context_scores[context_key] = max(0.0, score - 0.1)

    def record_observation(
        self,
        tool: str,
        phase: str,
        success: bool,
        output_summary: str = "",
    ) -> None:
        self._observations.append({
            "tool": tool,
            "phase": phase,
            "success": success,
            "output_summary": output_summary[:500],
            "timestamp": time.time(),
        })
        if len(self._observations) > 500:
            self._observations = self._observations[-300:]

    def record_strategy_result(
        self,
        conditions: dict[str, str],
        tool_sequence: list[str],
        success: bool,
    ) -> None:
        for sp in self._strategies:
            if sp.conditions == conditions and sp.tool_sequence == tool_sequence:
                if success:
                    sp.success_count += 1
                else:
                    sp.failure_count += 1
                return

        sp = StrategyPattern(
            conditions=conditions,
            tool_sequence=tool_sequence,
            success_count=1 if success else 0,
            failure_count=0 if success else 1,
        )
        self._strategies.append(sp)

    def recommend_tools(
        self, phase: str, tech_stack: dict[str, str] | None = None, top_n: int = 5
    ) -> list[tuple[str, float]]:
        scored: list[tuple[str, float]] = []

        for name, tp in self._tools.items():
            if tp.total_uses < 1:
                continue
            score = tp.effectiveness_score(self.decay_factor)
            if phase:
                ctx_score = tp.context_scores.get(phase, 0.5)
                score = score * 0.7 + ctx_score * 0.3
            scored.append((name, round(score, 3)))

        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_n]

    def should_avoid_tool(self, tool_name: str) -> bool:
        tp = self._tools.get(tool_name)
        if not tp:
            return False
        return tp.failure_streak >= self.min_observations

    def get_insights_for_context(
        self, phase: str = "", tech_stack: dict[str, str] | None = None
    ) -> str:
        relevant: list[LearnedInsight] = []
        for ins in self._insights:
            if phase and ins.conditions.get("phase") and ins.conditions["phase"] != phase:
                continue
            relevant.append(ins)

        if not relevant:
            return ""

        relevant.sort(key=lambda x: x.confidence, reverse=True)
        lines = ["## Learned Insights"]
        for ins in relevant[:8]:
            lines.append(f"- [{ins.category}] {ins.recommendation} (conf={ins.confidence:.0%})")
        return "\n".join(lines)

    def recommend_strategy(
        self, conditions: dict[str, str], min_reliability: float = 0.6
    ) -> StrategyPattern | None:
        best: StrategyPattern | None = None
        best_score = 0.0

        for sp in self._strategies:
            match_count = sum(1 for k, v in conditions.items() if sp.conditions.get(k) == v)
            if match_count == 0:
                continue
            if sp.reliability < min_reliability:
                continue
            score = sp.reliability * match_count
            if score > best_score:
                best = sp
                best_score = score

        return best

    def add_insight(self, category: str, recommendation: str, confidence: float = 0.7, conditions: dict[str, str] | None = None) -> None:
        self._insights.append(LearnedInsight(
            category=category,
            conditions=conditions or {},
            recommendation=recommendation,
            confidence=confidence,
        ))

    def get_summary(self) -> dict[str, Any]:
        return {
            "tools_tracked": len(self._tools),
            "strategies": len(self._strategies),
            "insights": len(self._insights),
            "observations": len(self._observations),
            "top_tools": self.recommend_tools("", top_n=3),
        }


class TargetMemoryStore:
    """Per-target intelligence persistence."""

    def __init__(self) -> None:
        self._cache: dict[str, TargetMemory] = {}

    def _path(self, target: str) -> Path:
        safe = target.replace("/", "_").replace(":", "_").replace(".", "_")[:100]
        return TARGET_MEMORY_DIR / f"{safe}.json"

    def load(self, target: str) -> TargetMemory:
        if target in self._cache:
            return self._cache[target]

        path = self._path(target)
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                mem = TargetMemory(
                    target=target,
                    endpoints=data.get("endpoints", []),
                    vulnerabilities=data.get("vulnerabilities", []),
                    waf_bypasses=data.get("waf_bypasses", []),
                    sensitive_params=data.get("sensitive_params", []),
                    tech_stack=data.get("tech_stack", {}),
                    auth_endpoints=data.get("auth_endpoints", []),
                    updated_at=data.get("updated_at", 0),
                )
                self._cache[target] = mem
                return mem
            except Exception:
                pass

        mem = TargetMemory(target=target)
        self._cache[target] = mem
        return mem

    def save(self, target: str) -> None:
        mem = self._cache.get(target)
        if not mem:
            return
        path = self._path(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        mem.updated_at = time.time()
        data = {
            "target": mem.target,
            "endpoints": mem.endpoints[-500:],
            "vulnerabilities": mem.vulnerabilities[-100:],
            "waf_bypasses": mem.waf_bypasses[-50:],
            "sensitive_params": mem.sensitive_params[-200:],
            "tech_stack": mem.tech_stack,
            "auth_endpoints": mem.auth_endpoints[-50:],
            "updated_at": mem.updated_at,
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def record_endpoint(self, target: str, endpoint: str) -> None:
        mem = self.load(target)
        if endpoint not in mem.endpoints:
            mem.endpoints.append(endpoint)

    def record_vulnerability(self, target: str, vuln: dict[str, Any]) -> None:
        mem = self.load(target)
        mem.vulnerabilities.append(vuln)

    def record_bypass(self, target: str, bypass: str) -> None:
        mem = self.load(target)
        if bypass not in mem.waf_bypasses:
            mem.waf_bypasses.append(bypass)

    def record_tech(self, target: str, key: str, value: str) -> None:
        mem = self.load(target)
        mem.tech_stack[key] = value

    def record_param(self, target: str, param: str) -> None:
        mem = self.load(target)
        if param not in mem.sensitive_params:
            mem.sensitive_params.append(param)

    def get_injection_text(self, target: str) -> str:
        mem = self.load(target)
        if not any([mem.endpoints, mem.vulnerabilities, mem.tech_stack, mem.waf_bypasses]):
            return ""

        lines = [f"## Target Intelligence: {target}"]
        if mem.tech_stack:
            lines.append(f"Tech stack: {json.dumps(mem.tech_stack)}")
        if mem.endpoints:
            lines.append(f"Known endpoints ({len(mem.endpoints)}): {', '.join(mem.endpoints[:15])}")
        if mem.vulnerabilities:
            lines.append(f"Previous vulns ({len(mem.vulnerabilities)}):")
            for v in mem.vulnerabilities[:5]:
                lines.append(f"  - {v.get('title', 'Unknown')}: {v.get('severity', 'info')}")
        if mem.waf_bypasses:
            lines.append(f"WAF bypasses that worked: {', '.join(mem.waf_bypasses[:5])}")
        if mem.sensitive_params:
            lines.append(f"Sensitive params: {', '.join(mem.sensitive_params[:10])}")

        return "\n".join(lines)

    def save_all(self) -> None:
        for target in list(self._cache.keys()):
            self.save(target)
