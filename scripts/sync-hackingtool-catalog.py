"""Fetch Z4nzu/hackingtool metadata and write a normalized JSON catalog.

Usage:
    python scripts/sync-hackingtool-catalog.py
    python scripts/sync-hackingtool-catalog.py --output saber-core/saber/vendor/hackingtool/tools_catalog.json
"""

from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any
from urllib.request import Request, urlopen

API_URL = "https://api.github.com/repos/Z4nzu/hackingtool/contents/tools"
RAW_BASE = "https://raw.githubusercontent.com/Z4nzu/hackingtool/master"
DEFAULT_OUTPUT = Path("saber-core/saber/vendor/hackingtool/tools_catalog.json")

_TOOL_KEYS = {
    "TITLE",
    "DESCRIPTION",
    "INSTALL_COMMANDS",
    "RUN_COMMANDS",
    "PROJECT_URL",
    "SUPPORTED_OS",
    "REQUIRES_ROOT",
    "REQUIRES_WIFI",
    "REQUIRES_GO",
    "REQUIRES_RUBY",
    "REQUIRES_JAVA",
    "REQUIRES_DOCKER",
    "TAGS",
    "ARCHIVED",
    "ARCHIVED_REASON",
}


def _fetch_text(url: str) -> str:
    req = Request(url, headers={"User-Agent": "saber-sync-script"})
    with urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _fetch_json(url: str) -> Any:
    return json.loads(_fetch_text(url))


def _camel_to_snake(value: str) -> str:
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", value)
    step2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1)
    return step2.lower()


def _normalize_slug(value: str) -> str:
    s = value.strip().lower()
    s = re.sub(r"[^a-z0-9]+", "_", s)
    return s.strip("_")


def _literal(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.List):
        out = []
        for el in node.elts:
            v = _literal(el)
            out.append(v)
        return out
    if isinstance(node, ast.Tuple):
        out = []
        for el in node.elts:
            v = _literal(el)
            out.append(v)
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _literal(node.left)
        right = _literal(node.right)
        if isinstance(left, str) and isinstance(right, str):
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            else:
                return None
        return "".join(parts)
    return None


def _inherits(class_def: ast.ClassDef, base_name: str) -> bool:
    for base in class_def.bases:
        if isinstance(base, ast.Name) and base.id == base_name:
            return True
        if isinstance(base, ast.Attribute) and base.attr == base_name:
            return True
    return False


def _tool_refs(node: ast.AST) -> list[str]:
    refs: list[str] = []
    if isinstance(node, (ast.List, ast.Tuple)):
        for el in node.elts:
            if isinstance(el, ast.Call) and isinstance(el.func, ast.Name):
                refs.append(el.func.id)
            elif isinstance(el, ast.Name):
                refs.append(el.id)
    return refs


def _parse_binary(command: str) -> str:
    s = (command or "").strip()
    if not s:
        return ""

    parts = [p.strip() for p in re.split(r"&&|;", s) if p.strip()]
    candidate = parts[-1] if parts else s

    if candidate.startswith("sudo "):
        candidate = candidate[5:].strip()
    if candidate.startswith("doas "):
        candidate = candidate[5:].strip()

    token = candidate.split()[0] if candidate else ""
    token = token.strip("'\"")
    if not token:
        return ""
    if token in {"cd", "echo", "printf", "export", "set"}:
        return ""
    if any(ch in token for ch in "|><$`"):
        return ""
    return token


def _first_binary(run_commands: list[str]) -> str:
    for raw in run_commands:
        b = _parse_binary(raw)
        if b:
            return b
    return ""


def _as_str_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        s = value.strip()
        return [s] if s else []
    return []


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _parse_tool_file(path: str, text: str) -> list[dict[str, Any]]:
    module = ast.parse(text)

    tool_meta_by_class: dict[str, dict[str, Any]] = {}
    category_by_class: dict[str, str] = {}

    for node in module.body:
        if not isinstance(node, ast.ClassDef):
            continue

        if _inherits(node, "HackingTool"):
            raw: dict[str, Any] = {}
            for stmt in node.body:
                if not isinstance(stmt, ast.Assign):
                    continue
                val = _literal(stmt.value)
                if val is None:
                    continue
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id in _TOOL_KEYS:
                        raw[target.id] = val
            tool_meta_by_class[node.name] = raw
            continue

        if _inherits(node, "HackingToolsCollection"):
            title = ""
            tool_refs: list[str] = []
            for stmt in node.body:
                if not isinstance(stmt, ast.Assign):
                    continue
                for target in stmt.targets:
                    if not isinstance(target, ast.Name):
                        continue
                    if target.id == "TITLE":
                        lit = _literal(stmt.value)
                        if isinstance(lit, str):
                            title = lit.strip()
                    elif target.id == "TOOLS":
                        tool_refs = _tool_refs(stmt.value)
            for ref in tool_refs:
                category_by_class.setdefault(ref, title)

    out: list[dict[str, Any]] = []
    for class_name, raw in tool_meta_by_class.items():
        install_commands = _as_str_list(raw.get("INSTALL_COMMANDS"))
        run_commands = _as_str_list(raw.get("RUN_COMMANDS"))
        title = str(raw.get("TITLE", class_name)).strip() or class_name
        command = _first_binary(run_commands)
        default_name = _normalize_slug(_camel_to_snake(class_name))
        name = _normalize_slug(command) if command else default_name
        if not name:
            name = default_name

        description = str(raw.get("DESCRIPTION", "")).strip()
        category = category_by_class.get(class_name) or path.rsplit("/", 1)[-1].replace(".py", "")

        out.append(
            {
                "name": name,
                "display_name": title,
                "class_name": class_name,
                "description": description,
                "command": command or name,
                "install_commands": install_commands,
                "run_commands": run_commands,
                "project_url": str(raw.get("PROJECT_URL", "")).strip(),
                "category": category,
                "source": "hackingtool",
                "source_file": path,
                "supported_os": _as_str_list(raw.get("SUPPORTED_OS")),
                "requires_root": _as_bool(raw.get("REQUIRES_ROOT", False)),
                "requires_go": _as_bool(raw.get("REQUIRES_GO", False)),
                "requires_ruby": _as_bool(raw.get("REQUIRES_RUBY", False)),
                "requires_java": _as_bool(raw.get("REQUIRES_JAVA", False)),
                "requires_docker": _as_bool(raw.get("REQUIRES_DOCKER", False)),
                "tags": _as_str_list(raw.get("TAGS")),
                "archived": _as_bool(raw.get("ARCHIVED", False)),
                "archived_reason": str(raw.get("ARCHIVED_REASON", "")).strip(),
            }
        )

    return out


def _merge_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}

    for row in rows:
        key = str(row.get("name", "")).strip()
        if not key:
            continue

        existing = merged.get(key)
        if existing is None:
            merged[key] = row
            continue

        for field in ("install_commands", "run_commands", "tags"):
            old = [str(x) for x in existing.get(field, []) if str(x)]
            new = [str(x) for x in row.get(field, []) if str(x)]
            combo: list[str] = []
            seen: set[str] = set()
            for item in old + new:
                if item not in seen:
                    seen.add(item)
                    combo.append(item)
            existing[field] = combo

        for field in (
            "description",
            "project_url",
            "display_name",
            "category",
            "source_file",
            "supported_os",
            "command",
        ):
            if not existing.get(field) and row.get(field):
                existing[field] = row[field]

        existing["requires_root"] = bool(existing.get("requires_root") or row.get("requires_root"))
        existing["requires_go"] = bool(existing.get("requires_go") or row.get("requires_go"))
        existing["requires_ruby"] = bool(existing.get("requires_ruby") or row.get("requires_ruby"))
        existing["requires_java"] = bool(existing.get("requires_java") or row.get("requires_java"))
        existing["requires_docker"] = bool(
            existing.get("requires_docker") or row.get("requires_docker")
        )
        existing["archived"] = bool(existing.get("archived") or row.get("archived"))
        if not existing.get("archived_reason") and row.get("archived_reason"):
            existing["archived_reason"] = row["archived_reason"]

    return sorted(merged.values(), key=lambda r: str(r.get("name", "")))


def build_catalog() -> dict[str, Any]:
    listing = _fetch_json(API_URL)
    files = [
        item
        for item in listing
        if isinstance(item, dict)
        and item.get("type") == "file"
        and str(item.get("name", "")).endswith(".py")
        and str(item.get("name")) != "__init__.py"
    ]

    rows: list[dict[str, Any]] = []
    for item in files:
        path = str(item.get("path"))
        raw_url = f"{RAW_BASE}/{path}"
        text = _fetch_text(raw_url)
        rows.extend(_parse_tool_file(path, text))

    merged = _merge_rows(rows)

    return {
        "source": "https://github.com/Z4nzu/hackingtool",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool_count": len(merged),
        "tools": merged,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync normalized hackingtool metadata")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    catalog = build_catalog()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    print(f"Wrote {catalog.get('tool_count', 0)} tools to {args.output}")


if __name__ == "__main__":
    main()
