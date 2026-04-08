"""Phase 6: REPORT GENERATION — compile findings into structured report."""

from __future__ import annotations

from saber.phases.base import AgentContext, PhaseBase, PhaseResult


class ReportPhase(PhaseBase):
    name = "REPORT"
    objectives = [
        "Compile all findings into a structured report",
        "Assign severity/CVSS scores",
        "Provide remediation recommendations",
        "Generate executive summary",
    ]
    entry_criteria = ["Findings available from previous phases"]
    exit_criteria = ["Report generated and exported"]

    async def execute(self, context: AgentContext) -> PhaseResult:
        findings = context.session.findings
        context.memory.add_context(
            "system",
            f"Report generation phase: {len(findings)} findings to document.",
        )

        return PhaseResult(
            phase=self.name,
            success=True,
            summary=f"Report generated with {len(findings)} findings",
            findings_count=len(findings),
            data={"findings_count": len(findings)},
        )
