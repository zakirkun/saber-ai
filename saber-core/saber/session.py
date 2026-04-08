"""Session management — create, persist, resume, and list sessions."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from saber.config import SaberConfig, load_config


class Phase(str, Enum):
    RECON = "RECON"
    ANALYZE = "ANALYZE"
    EXPLOIT = "EXPLOIT"
    POST_EXPLOIT = "POST_EXPLOIT"
    CLEANUP = "CLEANUP"
    REPORT = "REPORT"
    SPAWN = "SPAWN"
    THREAT_MODEL = "THREAT_MODEL"
    REMEDIATE = "REMEDIATE"


class SessionStatus(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    title: str = ""
    description: str = ""
    severity: str = "info"
    cvss_score: float | None = None
    evidence: str = ""
    tool: str = ""
    url: str = ""
    phase: str = ""
    is_false_positive: bool = False
    fp_confidence: float = 0.0
    verified: bool = False
    remediation: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class Scope(BaseModel):
    in_scope: list[str] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    wildcards: list[str] = Field(default_factory=list)


class Session(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    name: str = ""
    target: str = ""
    mode: str = "PENTEST"
    status: SessionStatus = SessionStatus.ACTIVE
    current_phase: Phase = Phase.RECON
    scope: Scope = Field(default_factory=Scope)
    findings: list[Finding] = Field(default_factory=list)
    iteration: int = 0
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: dict[str, Any] = Field(default_factory=dict)


class SessionManager:
    """Manages session lifecycle: create, save, resume, list, delete."""

    def __init__(self, config: SaberConfig | None = None) -> None:
        self.config = config or load_config()
        self.base_dir = Path(self.config.workspace.base_dir).expanduser()

    def _session_dir(self, session_id: str) -> Path:
        return self.base_dir / session_id

    def _session_file(self, session_id: str) -> Path:
        return self._session_dir(session_id) / "session.json"

    def create(self, target: str = "", mode: str = "PENTEST", name: str = "") -> Session:
        session = Session(target=target, mode=mode, name=name or target)
        self._init_workspace(session.id)
        self.save(session)
        return session

    def _init_workspace(self, session_id: str) -> None:
        sdir = self._session_dir(session_id)
        for sub in ("output", "scripts", "loot", "screenshots", "reports", "checklist"):
            (sdir / sub).mkdir(parents=True, exist_ok=True)

    def save(self, session: Session) -> None:
        session.updated_at = datetime.now(timezone.utc).isoformat()
        path = self._session_file(session.id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(session.model_dump_json(indent=2), encoding="utf-8")

    def load(self, session_id: str) -> Session:
        path = self._session_file(session_id)
        if not path.exists():
            raise FileNotFoundError(f"Session {session_id} not found")
        return Session.model_validate_json(path.read_text(encoding="utf-8"))

    def resume(self, session_id: str) -> Session:
        session = self.load(session_id)
        session.status = SessionStatus.ACTIVE
        self.save(session)
        return session

    def list_sessions(self) -> list[Session]:
        sessions: list[Session] = []
        if not self.base_dir.exists():
            return sessions
        for child in sorted(self.base_dir.iterdir()):
            sf = child / "session.json"
            if sf.exists():
                try:
                    sessions.append(Session.model_validate_json(sf.read_text(encoding="utf-8")))
                except Exception:
                    continue
        return sessions

    def delete(self, session_id: str) -> None:
        import shutil

        sdir = self._session_dir(session_id)
        if sdir.exists():
            shutil.rmtree(sdir)

    def is_in_scope(self, session: Session, target: str) -> bool:
        """Hard scope enforcement — returns True only if target is in scope."""
        if not session.scope.in_scope:
            return True
        for pattern in session.scope.out_of_scope:
            if pattern in target:
                return False
        for pattern in session.scope.in_scope:
            if pattern in target:
                return True
        for pattern in session.scope.wildcards:
            stripped = pattern.lstrip("*.")
            if target.endswith(stripped):
                return True
        return False
