"""Standardized output parsers for SABER V2 tool integrations.

Every external tool produces different output formats.  This module
normalises them into a list of ``ToolOutput`` objects so that the
DynamicWorkflowEngine can reason about results uniformly.

Design rules
------------
* Parser failures must **never** crash the system.
* Each parser is isolated — one bad parser cannot affect others.
* Unknown / empty output → empty list (not an exception).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

import structlog

logger = structlog.get_logger()


# ---------------------------------------------------------------------------
# Core data structures
# ---------------------------------------------------------------------------

class OutputType(str, Enum):
    URL = "url"
    IP = "ip"
    PORT = "port"
    SUBDOMAIN = "subdomain"
    FINDING = "finding"
    TECHNOLOGY = "technology"
    PARAMETER = "parameter"
    ENDPOINT = "endpoint"


@dataclass
class ToolOutput:
    """Normalised output from any external tool."""
    type: OutputType
    value: str
    source: str          # tool name that produced this
    confidence: int = 50 # 0-100
    metadata: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Individual tool parsers
# ---------------------------------------------------------------------------

def _parse_subfinder(raw: str, _tool: str = "subfinder") -> list[ToolOutput]:
    """Parse subfinder output (one subdomain per line)."""
    results: list[ToolOutput] = []
    for line in raw.strip().splitlines():
        domain = line.strip()
        if not domain or domain.startswith("[") or domain.startswith("#"):
            continue
        if re.match(r'^(?:[a-zA-Z0-9-]+\.)+[a-z]{2,}$', domain):
            results.append(ToolOutput(
                type=OutputType.SUBDOMAIN,
                value=domain,
                source=_tool,
                confidence=90,
            ))
    return results


def _parse_naabu(raw: str, _tool: str = "naabu") -> list[ToolOutput]:
    """Parse naabu output (host:port per line)."""
    results: list[ToolOutput] = []
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line or line.startswith("["):
            continue
        if ":" in line:
            host, port = line.rsplit(":", 1)
            if port.isdigit():
                results.append(ToolOutput(
                    type=OutputType.PORT,
                    value=line,
                    source=_tool,
                    confidence=95,
                    metadata={"host": host, "port": int(port)},
                ))
    return results


def _parse_httpx(raw: str, _tool: str = "httpx") -> list[ToolOutput]:
    """Parse httpx JSON-lines output (-json flag)."""
    results: list[ToolOutput] = []
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # httpx with -json outputs one JSON object per line
        try:
            obj = json.loads(line)
            url = obj.get("url", obj.get("input", ""))
            if url:
                meta = {
                    "status_code": obj.get("status_code", 0),
                    "title": obj.get("title", ""),
                    "tech": obj.get("tech", []),
                    "content_type": obj.get("content_type", ""),
                    "webserver": obj.get("webserver", ""),
                }
                results.append(ToolOutput(
                    type=OutputType.URL,
                    value=url,
                    source=_tool,
                    confidence=95,
                    metadata=meta,
                ))
                # Extract technology info
                for tech in meta.get("tech", []):
                    results.append(ToolOutput(
                        type=OutputType.TECHNOLOGY,
                        value=tech,
                        source=_tool,
                        confidence=80,
                        metadata={"url": url},
                    ))
        except (json.JSONDecodeError, KeyError):
            # Fallback: plain URL per line
            if line.startswith("http"):
                results.append(ToolOutput(
                    type=OutputType.URL,
                    value=line,
                    source=_tool,
                    confidence=70,
                ))
    return results


def _parse_nuclei(raw: str, _tool: str = "nuclei") -> list[ToolOutput]:
    """Parse nuclei output (JSON-lines with -jsonl flag)."""
    results: list[ToolOutput] = []
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            template_id = obj.get("template-id", obj.get("templateID", "unknown"))
            severity = obj.get("info", {}).get("severity", "info")
            matched = obj.get("matched-at", obj.get("host", ""))
            conf_map = {"critical": 95, "high": 85, "medium": 65, "low": 40, "info": 20}
            results.append(ToolOutput(
                type=OutputType.FINDING,
                value=f"[{severity.upper()}] {template_id} @ {matched}",
                source=_tool,
                confidence=conf_map.get(severity, 50),
                metadata={
                    "template_id": template_id,
                    "severity": severity,
                    "matched_at": matched,
                    "name": obj.get("info", {}).get("name", ""),
                    "description": obj.get("info", {}).get("description", ""),
                },
            ))
        except (json.JSONDecodeError, KeyError):
            # Fallback: bracketed nuclei output like [severity] [template-id] url
            m = re.match(r'\[(\w+)\]\s+\[([^\]]+)\]\s+(.+)', line)
            if m:
                results.append(ToolOutput(
                    type=OutputType.FINDING,
                    value=line,
                    source=_tool,
                    confidence=60,
                    metadata={"severity": m.group(1), "template_id": m.group(2), "matched_at": m.group(3)},
                ))
    return results


def _parse_katana(raw: str, _tool: str = "katana") -> list[ToolOutput]:
    """Parse katana crawler output (one URL per line)."""
    results: list[ToolOutput] = []
    for line in raw.strip().splitlines():
        url = line.strip()
        if not url or not url.startswith("http"):
            continue
        out_type = OutputType.ENDPOINT
        meta: dict = {}
        # Detect parameters in URLs
        if "?" in url:
            out_type = OutputType.PARAMETER
            meta["has_params"] = True
        results.append(ToolOutput(
            type=out_type,
            value=url,
            source=_tool,
            confidence=85,
            metadata=meta,
        ))
    return results


def _parse_ppmap(raw: str, _tool: str = "ppmap") -> list[ToolOutput]:
    """Parse ppmap prototype pollution scanner output."""
    results: list[ToolOutput] = []
    for line in raw.strip().splitlines():
        line = line.strip()
        if "[VULNERABLE]" in line.upper() or "vulnerable" in line.lower():
            results.append(ToolOutput(
                type=OutputType.FINDING,
                value=line,
                source=_tool,
                confidence=90,
                metadata={"vuln_type": "prototype_pollution"},
            ))
        elif line.startswith("http") and "?" in line:
            results.append(ToolOutput(
                type=OutputType.PARAMETER,
                value=line,
                source=_tool,
                confidence=60,
            ))
    return results


def _parse_generic(raw: str, _tool: str = "unknown") -> list[ToolOutput]:
    """Fallback parser for unrecognised tools — extract URLs and IPs."""
    results: list[ToolOutput] = []
    urls = re.findall(r'https?://[^\s<>"\']+', raw)
    for u in urls:
        results.append(ToolOutput(type=OutputType.URL, value=u, source=_tool, confidence=30))
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', raw)
    for ip in ips:
        results.append(ToolOutput(type=OutputType.IP, value=ip, source=_tool, confidence=30))
    return results


# ---------------------------------------------------------------------------
# Parser registry
# ---------------------------------------------------------------------------

PARSERS: dict[str, Callable[[str, str], list[ToolOutput]]] = {
    "subfinder": _parse_subfinder,
    "naabu": _parse_naabu,
    "httpx": _parse_httpx,
    "nuclei": _parse_nuclei,
    "katana": _parse_katana,
    "ppmap": _parse_ppmap,
}


def parse_tool_output(tool_name: str, raw_output: str) -> list[ToolOutput]:
    """Parse raw tool output into normalised ToolOutput objects.

    This function is the **only** entry point the engine should use.
    It guarantees:
    * Never raises an exception
    * Returns an empty list on failure
    """
    if not raw_output or not raw_output.strip():
        return []

    parser = PARSERS.get(tool_name, _parse_generic)
    try:
        results = parser(raw_output, tool_name)
        logger.debug("parsed_tool_output", tool=tool_name, results_count=len(results))
        return results
    except Exception:
        logger.exception("parser_failed", tool=tool_name)
        return []
