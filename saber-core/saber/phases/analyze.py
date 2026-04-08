"""Phase 2: ANALYSIS — vulnerability scanning, endpoint discovery, threat modeling."""

from __future__ import annotations

from saber.phases.base import AgentContext, PhaseBase, PhaseResult


class AnalyzePhase(PhaseBase):
    name = "ANALYZE"
    objectives = [
        "Run vulnerability scanners against discovered assets",
        "Discover hidden endpoints and parameters",
        "Analyze authentication mechanisms",
        "Map API endpoints",
        "Identify potential vulnerability classes",
    ]
    entry_criteria = ["Reconnaissance completed", "Attack surface mapped"]
    exit_criteria = [
        "Vulnerability scan completed",
        "Endpoints discovered",
        "Auth mechanisms analyzed",
        "Potential vulnerabilities identified",
    ]

    async def execute(self, context: AgentContext) -> PhaseResult:
        target = context.session.target
        findings_count = 0

        nuclei_result = await context.docker.exec(
            f"nuclei -u {target} -severity critical,high,medium -silent",
            timeout=900,
        )
        if nuclei_result.stdout:
            lines = nuclei_result.stdout.strip().splitlines()
            findings_count += len(lines)

        ffuf_result = await context.docker.exec(
            f"ffuf -u {target}/FUZZ -w /usr/share/wordlists/dirb/common.txt "
            f"-mc 200,301,302,403 -s",
            timeout=600,
        )

        nikto_result = await context.docker.exec(
            f"nikto -h {target} -maxtime 300", timeout=360
        )

        context.memory.add_context(
            "tool",
            f"Analysis complete: {findings_count} potential findings from Nuclei",
        )

        return PhaseResult(
            phase=self.name,
            success=True,
            summary=f"Found {findings_count} potential vulnerabilities",
            findings_count=findings_count,
            data={
                "nuclei_output": nuclei_result.stdout[:2000],
                "ffuf_output": (ffuf_result.stdout or "")[:2000],
                "nikto_output": (nikto_result.stdout or "")[:2000],
            },
        )
