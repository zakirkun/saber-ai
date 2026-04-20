"""ppmap Multi-Signal Enforcement Engine

Provides deterministic execution logic and verification for the ppmap prototype pollution scanner.
"""

from __future__ import annotations

import time
from enum import Enum
from typing import TYPE_CHECKING, Any

import structlog

if TYPE_CHECKING:
    from saber.agent.workflow_engine import SharedContext, TaskDeduplicator
    from saber.agent.agent_v2 import TaskPriority  # Assuming Priority enum exists

logger = structlog.get_logger()


class PpmapSignal(Enum):
    TECH_JQUERY       = "tech_jquery"
    TECH_LODASH       = "tech_lodash"
    TECH_NODEJS       = "tech_nodejs"
    TECH_EXPRESS      = "tech_express"
    TECH_VUEJS        = "tech_vuejs"
    TECH_REACT        = "tech_react"
    CONTENT_TYPE_JSON = "content_type_json"
    BRACKET_PARAMS    = "bracket_params"
    NESTED_JSON_BODY  = "nested_json_body"
    API_ENDPOINT      = "api_endpoint"
    POST_METHOD       = "post_method"
    JS_FILE_DETECTED  = "js_file_detected"


SIGNAL_WEIGHTS = {
    PpmapSignal.TECH_JQUERY:       40,
    PpmapSignal.TECH_LODASH:       35,
    PpmapSignal.TECH_NODEJS:       30,
    PpmapSignal.TECH_EXPRESS:      30,
    PpmapSignal.TECH_VUEJS:        20,
    PpmapSignal.TECH_REACT:        15,
    PpmapSignal.CONTENT_TYPE_JSON: 25,
    PpmapSignal.BRACKET_PARAMS:    35,
    PpmapSignal.NESTED_JSON_BODY:  30,
    PpmapSignal.API_ENDPOINT:      15,
    PpmapSignal.POST_METHOD:       10,
    PpmapSignal.JS_FILE_DETECTED:  10,
}


def collect_signals(endpoint: str, context: SharedContext) -> set[PpmapSignal]:
    """Passively collect signals from existing context without running new tools."""
    signals = set()
    
    # === Source 1: Tech Stack ===
    tech_lower = {t.lower() for t in context.tech_stack}
    tech_map = {
        "jquery":  PpmapSignal.TECH_JQUERY,
        "lodash":  PpmapSignal.TECH_LODASH,
        "node.js": PpmapSignal.TECH_NODEJS,
        "nodejs":  PpmapSignal.TECH_NODEJS,
        "express": PpmapSignal.TECH_EXPRESS,
        "vue.js":  PpmapSignal.TECH_VUEJS,
        "vue":     PpmapSignal.TECH_VUEJS,
        "react":   PpmapSignal.TECH_REACT,
        "next.js": PpmapSignal.TECH_REACT,
    }
    for keyword, signal in tech_map.items():
        if any(keyword in t for t in tech_lower):
            signals.add(signal)
            
    # === Source 2: URL Structure ===
    if "[" in endpoint and "]" in endpoint:
        signals.add(PpmapSignal.BRACKET_PARAMS)
        
    if "/api/" in endpoint.lower() or "/graphql" in endpoint.lower():
        signals.add(PpmapSignal.API_ENDPOINT)
        
    # === Source 3: HTTP Metadata ===
    endpoint_meta = context.tech_stack.get(f"meta:{endpoint}", {})
    if isinstance(endpoint_meta, dict):
        content_type = endpoint_meta.get("content_type", "")
        if "application/json" in content_type.lower():
            signals.add(PpmapSignal.CONTENT_TYPE_JSON)
            
        method = endpoint_meta.get("method", "GET")
        if method.upper() in ("POST", "PUT", "PATCH"):
            signals.add(PpmapSignal.POST_METHOD)
            
    # === Source 4: JS File Presence ===
    if any(ep.endswith(".js") for ep in context.endpoints):
        signals.add(PpmapSignal.JS_FILE_DETECTED)
        
    return signals


class PpmapEnforcementGate:
    """Deterministic gate for executing ppmap."""
    
    THRESHOLD = 40
    
    def __init__(self, dedup: TaskDeduplicator, audit_log: list[dict[str, Any]]):
        self.dedup = dedup
        self.audit_log = audit_log
        
    def evaluate(self, endpoint: str, context: SharedContext) -> dict[str, Any] | None:
        """Returns task config if ppmap MUST run, else None."""
        signals = collect_signals(endpoint, context)
        score = sum(SIGNAL_WEIGHTS[s] for s in signals)
        
        # Anti-noise: explicit skip conditions
        if self._should_skip(endpoint, context):
            self.audit_log.append({
                "action": "SKIP", "endpoint": endpoint,
                "reason": "anti_noise_filter", "score": score,
            })
            return None
            
        if score < self.THRESHOLD:
            self.audit_log.append({
                "action": "BELOW_THRESHOLD", "endpoint": endpoint,
                "score": score, "signals": [s.value for s in signals],
            })
            return None
            
        # Deduplication check
        if self.dedup.is_duplicate("ppmap", endpoint):
            self.audit_log.append({
                "action": "DEDUP_SKIP", "endpoint": endpoint,
            })
            return None
            
        # ENFORCE: ppmap MUST execute
        self.audit_log.append({
            "action": "ENFORCE",
            "endpoint": endpoint,
            "score": score,
            "signals": [s.value for s in signals],
        })
        
        # Import TaskPriority here to avoid circular imports if necessary,
        # but relying on string if importing is tricky
        from saber.agent.agent_v2 import TaskPriority
        
        return {
            "name": f"ppmap_enforced_{hash(endpoint) % 10000}",
            "target": endpoint,
            "tool": "ppmap",
            "priority": TaskPriority.CRITICAL if score >= 70 else TaskPriority.HIGH,
            "context": {
                "trigger": "enforcement_gate",
                "score": score,
                "signals": [s.value for s in signals],
            },
        }

    def _should_skip(self, endpoint: str, context: SharedContext) -> bool:
        """Hard skip rules — these override score."""
        static_ext = (".css", ".png", ".jpg", ".gif", ".ico", ".svg", ".woff", ".ttf", ".pdf")
        if any(endpoint.lower().endswith(ext) for ext in static_ext):
            return True
            
        non_js = {"php", "asp.net", "java", "go", "ruby", "django", "flask", "laravel"}
        tech_lower = {t.lower() for t in context.tech_stack}
        is_non_js = any(t in tech_lower for t in non_js)
        has_js_client = any(t in tech_lower for t in ("jquery", "react", "vue", "angular"))
        
        if is_non_js and not has_js_client:
            return True
            
        return False


class PpmapExecutionVerifier:
    """Confirms ppmap was actually executed and results were stored."""
    
    def __init__(self) -> None:
        self.ledger: list[dict[str, Any]] = []
        
    def on_task_created(self, task_id: str, endpoint: str, score: int) -> None:
        self.ledger.append({
            "phase": "CREATED", "task_id": task_id,
            "endpoint": endpoint, "score": score,
            "timestamp": time.time(),
        })
        logger.info("ppmap_task_created", task_id=task_id, endpoint=endpoint, score=score)
        
    def on_task_executed(self, task_id: str, exit_code: int, output_len: int) -> None:
        self.ledger.append({
            "phase": "EXECUTED", "task_id": task_id,
            "exit_code": exit_code, "output_chars": output_len,
            "timestamp": time.time(),
        })
        logger.info("ppmap_task_executed", task_id=task_id, exit_code=exit_code)
        
    def on_finding_stored(self, task_id: str, finding_id: str, severity: str) -> None:
        self.ledger.append({
            "phase": "FINDING_STORED", "task_id": task_id,
            "finding_id": finding_id, "severity": severity,
            "timestamp": time.time(),
        })
        logger.info("ppmap_finding_stored", task_id=task_id, finding_id=finding_id)
        
    def generate_report(self) -> dict[str, Any]:
        """Generate integrity report for ppmap execution."""
        created = [e for e in self.ledger if e["phase"] == "CREATED"]
        executed = [e for e in self.ledger if e["phase"] == "EXECUTED"]
        findings = [e for e in self.ledger if e["phase"] == "FINDING_STORED"]
        
        created_ids = {e["task_id"] for e in created}
        executed_ids = {e["task_id"] for e in executed}
        missed = created_ids - executed_ids
        
        return {
            "total_enforced": len(created),
            "total_executed": len(executed),
            "total_findings": len(findings),
            "missed_executions": list(missed),
            "integrity": "PASS" if not missed else "FAIL",
        }
