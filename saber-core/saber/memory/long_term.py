"""Long-term memory — SQLite-backed persistent storage."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite

from saber.config import SABER_HOME

DB_PATH = SABER_HOME / "memory.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT DEFAULT 'info',
    cvss_score REAL,
    evidence TEXT,
    tool TEXT,
    url TEXT,
    phase TEXT,
    verified INTEGER DEFAULT 0,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    target TEXT,
    username TEXT,
    password TEXT,
    token TEXT,
    source TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS tech_stack (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    target TEXT,
    technology TEXT NOT NULL,
    version TEXT,
    category TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS session_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    data TEXT,
    created_at TEXT
);

CREATE VIRTUAL TABLE IF NOT EXISTS findings_fts USING fts5(
    id, title, description, evidence, content=findings
);
"""


class LongTermMemory:
    """Persistent SQLite-backed memory with full-text search."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or DB_PATH
        self._db: aiosqlite.Connection | None = None

    async def initialize(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._db = await aiosqlite.connect(str(self.db_path))
        await self._db.executescript(_SCHEMA)
        await self._db.commit()

    async def close(self) -> None:
        if self._db:
            await self._db.close()
            self._db = None

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    async def store_finding(self, session_id: str, finding: dict[str, Any]) -> None:
        assert self._db is not None
        await self._db.execute(
            """INSERT OR REPLACE INTO findings
               (id, session_id, title, description, severity, cvss_score,
                evidence, tool, url, phase, verified, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding.get("id", ""),
                session_id,
                finding.get("title", ""),
                finding.get("description", ""),
                finding.get("severity", "info"),
                finding.get("cvss_score"),
                finding.get("evidence", ""),
                finding.get("tool", ""),
                finding.get("url", ""),
                finding.get("phase", ""),
                1 if finding.get("verified") else 0,
                self._now(),
            ),
        )
        await self._db.execute(
            "INSERT INTO findings_fts (id, title, description, evidence) VALUES (?, ?, ?, ?)",
            (
                finding.get("id", ""),
                finding.get("title", ""),
                finding.get("description", ""),
                finding.get("evidence", ""),
            ),
        )
        await self._db.commit()

    async def store_credential(
        self, session_id: str, target: str, username: str = "", password: str = "",
        token: str = "", source: str = "",
    ) -> None:
        assert self._db is not None
        await self._db.execute(
            """INSERT INTO credentials
               (session_id, target, username, password, token, source, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (session_id, target, username, password, token, source, self._now()),
        )
        await self._db.commit()

    async def store_tech(
        self, session_id: str, target: str, technology: str,
        version: str = "", category: str = "",
    ) -> None:
        assert self._db is not None
        await self._db.execute(
            """INSERT INTO tech_stack
               (session_id, target, technology, version, category, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (session_id, target, technology, version, category, self._now()),
        )
        await self._db.commit()

    async def log_event(self, session_id: str, event_type: str, data: Any = None) -> None:
        assert self._db is not None
        await self._db.execute(
            """INSERT INTO session_history (session_id, event_type, data, created_at)
               VALUES (?, ?, ?, ?)""",
            (session_id, event_type, json.dumps(data) if data else None, self._now()),
        )
        await self._db.commit()

    async def search_findings(self, query: str, limit: int = 20) -> list[dict[str, Any]]:
        assert self._db is not None
        cursor = await self._db.execute(
            """SELECT f.* FROM findings f
               JOIN findings_fts fts ON f.id = fts.id
               WHERE findings_fts MATCH ?
               LIMIT ?""",
            (query, limit),
        )
        rows = await cursor.fetchall()
        cols = [d[0] for d in cursor.description]
        return [dict(zip(cols, row)) for row in rows]

    async def get_findings(self, session_id: str) -> list[dict[str, Any]]:
        assert self._db is not None
        cursor = await self._db.execute(
            "SELECT * FROM findings WHERE session_id = ? ORDER BY created_at DESC",
            (session_id,),
        )
        rows = await cursor.fetchall()
        cols = [d[0] for d in cursor.description]
        return [dict(zip(cols, row)) for row in rows]

    async def get_credentials(self, session_id: str) -> list[dict[str, Any]]:
        assert self._db is not None
        cursor = await self._db.execute(
            "SELECT * FROM credentials WHERE session_id = ?", (session_id,)
        )
        rows = await cursor.fetchall()
        cols = [d[0] for d in cursor.description]
        return [dict(zip(cols, row)) for row in rows]

    async def get_tech_stack(self, session_id: str) -> list[dict[str, Any]]:
        assert self._db is not None
        cursor = await self._db.execute(
            "SELECT * FROM tech_stack WHERE session_id = ?", (session_id,)
        )
        rows = await cursor.fetchall()
        cols = [d[0] for d in cursor.description]
        return [dict(zip(cols, row)) for row in rows]
