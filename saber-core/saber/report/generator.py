"""ReportGenerator — produces Markdown, HTML, and PDF reports from session data."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import structlog
from jinja2 import Environment, FileSystemLoader, select_autoescape

from saber.report.severity import group_by_severity, severity_stats
from saber.session import Session

logger = structlog.get_logger()

TEMPLATES_DIR = Path(__file__).parent / "templates"


class ReportGenerator:
    """Generates structured penetration test reports in multiple formats."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=select_autoescape(["html"]),
        )

    async def generate(
        self,
        session: Session,
        output_dir: Path,
        fmt: str = "markdown",
        template: str = "standard",
    ) -> Path:
        findings_dicts = [f.model_dump() for f in session.findings]
        context = self._build_context(session, findings_dicts)

        if fmt == "markdown":
            return await self._generate_markdown(context, output_dir, template)
        elif fmt == "html":
            return await self._generate_html(context, output_dir, template)
        elif fmt == "pdf":
            return await self._generate_pdf(context, output_dir, template)
        else:
            raise ValueError(f"Unsupported format: {fmt}")

    def _build_context(self, session: Session, findings: list[dict]) -> dict[str, Any]:
        grouped = group_by_severity(findings)
        stats = severity_stats(findings)

        return {
            "session_id": session.id,
            "target": session.target,
            "mode": session.mode,
            "created_at": session.created_at,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "findings": findings,
            "findings_by_severity": grouped,
            "stats": stats,
            "total_findings": len(findings),
            "scope": session.scope.model_dump(),
            "metadata": session.metadata,
        }

    async def _generate_markdown(
        self, context: dict, output_dir: Path, template: str
    ) -> Path:
        md = self._render_markdown(context)
        path = output_dir / f"report_{context['session_id']}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(md, encoding="utf-8")
        logger.info("report_generated", format="markdown", path=str(path))
        return path

    async def _generate_html(
        self, context: dict, output_dir: Path, template: str
    ) -> Path:
        md_content = self._render_markdown(context)
        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SABER Report — {context['target']}</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 900px; margin: 0 auto; padding: 2rem; background: #0a0a0a; color: #e0e0e0; }}
h1 {{ color: #00ff88; border-bottom: 2px solid #00ff88; padding-bottom: 0.5rem; }}
h2 {{ color: #00ccff; }} h3 {{ color: #ff6600; }}
.critical {{ color: #ff0040; font-weight: bold; }} .high {{ color: #ff6600; }} .medium {{ color: #ffcc00; }} .low {{ color: #00ccff; }}
pre {{ background: #1a1a2e; padding: 1rem; border-radius: 8px; overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; }} th, td {{ border: 1px solid #333; padding: 8px; text-align: left; }}
th {{ background: #1a1a2e; }}
</style></head><body>
<pre>{md_content}</pre>
</body></html>"""
        path = output_dir / f"report_{context['session_id']}.html"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
        logger.info("report_generated", format="html", path=str(path))
        return path

    async def _generate_pdf(
        self, context: dict, output_dir: Path, template: str
    ) -> Path:
        html_path = await self._generate_html(context, output_dir, template)
        pdf_path = output_dir / f"report_{context['session_id']}.pdf"

        try:
            from weasyprint import HTML

            HTML(filename=str(html_path)).write_pdf(str(pdf_path))
            logger.info("report_generated", format="pdf", path=str(pdf_path))
        except ImportError:
            logger.warning("weasyprint_not_available, falling back to HTML only")
            return html_path

        return pdf_path

    def _render_markdown(self, context: dict) -> str:
        lines: list[str] = []
        lines.append(f"# SABER Penetration Test Report")
        lines.append(f"")
        lines.append(f"**Target:** {context['target']}")
        lines.append(f"**Mode:** {context['mode']}")
        lines.append(f"**Session:** {context['session_id']}")
        lines.append(f"**Date:** {context['generated_at']}")
        lines.append(f"")

        lines.append("## Executive Summary")
        lines.append(f"")
        stats = context["stats"]
        lines.append(f"Total findings: **{context['total_findings']}**")
        lines.append(f"")
        lines.append(f"| Severity | Count |")
        lines.append(f"|----------|-------|")
        for sev in ("critical", "high", "medium", "low", "info"):
            lines.append(f"| {sev.capitalize()} | {stats.get(sev, 0)} |")
        lines.append(f"")

        lines.append("## Scope")
        lines.append(f"")
        scope = context.get("scope", {})
        if scope.get("in_scope"):
            lines.append("**In Scope:** " + ", ".join(scope["in_scope"]))
        if scope.get("out_of_scope"):
            lines.append("**Out of Scope:** " + ", ".join(scope["out_of_scope"]))
        lines.append(f"")

        lines.append("## Findings")
        lines.append(f"")
        for sev in ("critical", "high", "medium", "low", "info"):
            findings = context["findings_by_severity"].get(sev, [])
            if not findings:
                continue
            lines.append(f"### {sev.capitalize()} ({len(findings)})")
            lines.append(f"")
            for i, f in enumerate(findings, 1):
                lines.append(f"#### {i}. {f.get('title', 'Untitled')}")
                lines.append(f"")
                if f.get("description"):
                    lines.append(f"**Description:** {f['description']}")
                if f.get("url"):
                    lines.append(f"**URL:** {f['url']}")
                if f.get("tool"):
                    lines.append(f"**Tool:** {f['tool']}")
                if f.get("cvss_score"):
                    lines.append(f"**CVSS:** {f['cvss_score']}")
                if f.get("evidence"):
                    lines.append(f"**Evidence:**")
                    lines.append(f"```")
                    lines.append(f"{f['evidence'][:1000]}")
                    lines.append(f"```")
                if f.get("remediation"):
                    lines.append(f"**Remediation:** {f['remediation']}")
                lines.append(f"")

        lines.append("---")
        lines.append(f"*Generated by SABER v0.1.0*")

        return "\n".join(lines)
