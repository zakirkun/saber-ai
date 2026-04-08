"""Phase 1: RECONNAISSANCE — subdomain enum, port scan, tech fingerprint, OSINT."""

from __future__ import annotations

from saber.ai.base import Message
from saber.phases.base import AgentContext, PhaseBase, PhaseResult


class ReconPhase(PhaseBase):
    name = "RECON"
    objectives = [
        "Enumerate subdomains and related assets",
        "Identify open ports and running services",
        "Fingerprint technologies and frameworks",
        "Map the attack surface",
    ]
    entry_criteria = ["Target defined", "Scope configured"]
    exit_criteria = [
        "Subdomains enumerated",
        "Ports scanned",
        "Technology stack identified",
        "Attack surface documented",
    ]

    async def execute(self, context: AgentContext) -> PhaseResult:
        target = context.session.target
        results: dict = {"subdomains": [], "ports": [], "technologies": []}

        subdomain_result = await context.docker.exec(
            f"subfinder -d {target} -silent", timeout=300
        )
        if subdomain_result.stdout:
            results["subdomains"] = subdomain_result.stdout.strip().splitlines()

        httpx_result = await context.docker.exec(
            f"echo '{target}' | httpx -silent -status-code -title -tech-detect",
            timeout=300,
        )
        if httpx_result.stdout:
            results["technologies"] = httpx_result.stdout.strip().splitlines()

        port_result = await context.docker.exec(
            f"naabu -host {target} -top-ports 1000 -silent", timeout=300
        )
        if port_result.stdout:
            results["ports"] = port_result.stdout.strip().splitlines()

        context.memory.add_context("tool", f"Recon results: {len(results['subdomains'])} subdomains, "
                                            f"{len(results['ports'])} ports, "
                                            f"{len(results['technologies'])} tech entries")

        return PhaseResult(
            phase=self.name,
            success=True,
            summary=f"Discovered {len(results['subdomains'])} subdomains, "
                    f"{len(results['ports'])} open ports",
            findings_count=0,
            data=results,
        )

    async def check_entry(self, context: AgentContext) -> bool:
        return bool(context.session.target)

    async def check_completion(self, context: AgentContext) -> bool:
        response = await context.router.generate([Message(
            role="user",
            content=(
                f"Based on recon for {context.session.target}, "
                "have we sufficiently mapped the attack surface? Answer yes/no briefly."
            ),
        )])
        return "yes" in response.content.lower()
