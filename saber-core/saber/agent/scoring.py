"""ScoringEngine — Multi-factor task prioritization for SABER V2."""

from __future__ import annotations
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from saber.agent.models_v2 import PentestTask, SharedContext

class ScoringEngine:
    """Calculates priority scores for tasks based on real-world pentest metrics."""
    
    # Severity weights
    SEVERITY_MAP = {
        "critical": 10.0,
        "high": 8.0,
        "medium": 5.0,
        "low": 2.0,
        "info": 1.0
    }
    
    # Asset weights
    ASSET_WEIGHTS = {
        "/api/": 1.5,
        "/auth/": 2.0,
        "/login": 2.0,
        "/admin": 2.5,
        "graphql": 1.8,
        ".json": 1.3
    }

    def calculate_score(self, task: PentestTask, context: SharedContext) -> float:
        """
        Score = (BaseSeverity × Confidence × Exploitability) 
                × AssetValue 
                × (1 - WAF_Risk) 
                × HistoricalSuccessRate
        """
        severity = task.context.get("severity", "medium")
        base_severity = self.SEVERITY_MAP.get(severity.lower(), 5.0)
        confidence = task.context.get("confidence", 0.5)
        exploitability = task.context.get("exploitability", 0.7)
        
        # 1. Base Score
        score = base_severity * confidence * exploitability
        
        # 2. Asset Value
        asset_multiplier = 1.0
        for keyword, weight in self.ASSET_WEIGHTS.items():
            if keyword in task.target.lower():
                asset_multiplier = max(asset_multiplier, weight)
        score *= asset_multiplier
        
        # 3. WAF Risk
        waf_data = context.waf_status.get(task.target, {})
        waf_risk = waf_data.get("risk_level", 0.1) # 0.0 to 1.0
        score *= (1.0 - waf_risk)
        
        # 4. Historical Success Rate
        # TODO: Implement tool performance tracking in SharedContext
        history = context.tech_stack.get("tool_stats", {})
        success_rate = history.get(task.tool, {}).get("success_rate", 1.0)
        score *= success_rate
        
        return round(score, 2)

    def prioritize_tasks(self, tasks: list[PentestTask], context: SharedContext) -> list[PentestTask]:
        """Rank and sort a batch of tasks."""
        for t in tasks:
            t.score = self.calculate_score(t, context)
        
        # Sort by Priority Enum first (CRITICAL first), then by calculated score (Highest first)
        return sorted(tasks, key=lambda x: (x.priority.value, -x.score))
