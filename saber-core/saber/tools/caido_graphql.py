# GraphQL client for Caido — adapted from yuusha-project/airecon-promax
# airecon/proxy/caido_client.py (MIT / project license). See repository for full history.

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import structlog

from saber.config import SaberConfig

logger = structlog.get_logger()

_CREATE_REPLAY_SESSION = """mutation CreateReplaySession($input: CreateReplaySessionInput!) {
  createReplaySession(input: $input) {
    session {
      id
      name
      activeEntry { id }
    }
  }
}"""

_START_REPLAY_TASK = """mutation StartReplayTask($sessionId: ID!, $input: StartReplayTaskInput!) {
  startReplayTask(sessionId: $sessionId, input: $input) {
    error { __typename }
    task {
      id
      replayEntry { id }
    }
  }
}"""

_GET_REPLAY_ENTRY = """query GetReplayEntry($id: ID!) {
  replayEntry(id: $id) {
    id
    error
    request {
      id
      response {
        id
        statusCode
        length
        roundtripTime
        raw
        createdAt
      }
    }
  }
}"""

# Best-effort: schema may vary between Caido releases (see docs.caido.io GraphQL).
HTTP_REQUESTS_LIST = """query SaberHttpRequests($filter: String, $first: Int!) {
  httpRequests(filter: $filter, first: $first) {
    edges {
      cursor
      node {
        id
        method
        host
        path
        createdAt
        response { statusCode length }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}"""


class CaidoGraphQLClient:
    """Caido GraphQL API — guest auth + replay + best-effort history queries."""

    _auth_fail_warn_interval_sec = 60.0

    def __init__(self, config: SaberConfig) -> None:
        self._config = config
        self._token: str | None = None
        self._state_lock = threading.Lock()
        self._last_auth_fail_warn_ts = 0.0
        self._auth_fail_count = 0
        self._bootstrap_cooldown_sec = 120.0
        self._last_bootstrap_attempt_ts = 0.0

    def _base_url(self) -> str:
        return (self._config.caido.graphql_url or "").strip() or "http://127.0.0.1:8080/graphql"

    def _warn_auth_failure(self, err: Exception) -> None:
        with self._state_lock:
            self._auth_fail_count += 1
            now = time.monotonic()
            should_warn = (
                self._last_auth_fail_warn_ts == 0.0
                or (now - self._last_auth_fail_warn_ts) >= self._auth_fail_warn_interval_sec
            )
            if should_warn:
                logger.warning(
                    "caido_auth_failed",
                    error=str(err)[:200],
                    failures=self._auth_fail_count,
                )
                self._last_auth_fail_warn_ts = now

    def _mark_auth_success(self) -> None:
        with self._state_lock:
            if self._auth_fail_count:
                logger.info("caido_auth_recovered", failures=self._auth_fail_count)
            self._auth_fail_count = 0
            self._last_auth_fail_warn_ts = 0.0

    async def _try_guest_login(self) -> str | None:
        try:
            async with httpx.AsyncClient(timeout=10.0) as c:
                resp = await c.post(
                    self._base_url(),
                    json={"query": "mutation { loginAsGuest { token { accessToken } } }"},
                    headers={"Content-Type": "application/json"},
                )
                data = resp.json()
                token = (
                    data.get("data", {})
                    .get("loginAsGuest", {})
                    .get("token", {})
                    .get("accessToken")
                )
                if isinstance(token, str) and token:
                    return token
                raise RuntimeError("loginAsGuest returned empty accessToken")
        except Exception as e:
            self._warn_auth_failure(e)
            return None

    def _find_bootstrap_command(self) -> list[str] | None:
        path_cmd = shutil.which("caido-setup")
        if path_cmd:
            return [path_cmd]
        here = Path(__file__).resolve()
        repo_cmd = here.parents[3] / "docker" / "containers" / "caido-setup"
        if repo_cmd.is_file():
            if os.access(repo_cmd, os.X_OK):
                return [str(repo_cmd)]
            return ["bash", str(repo_cmd)]
        return None

    def _extract_token_from_bootstrap_output(self, text: str) -> str | None:
        m = re.search(r"Access Token:\s*([^\s\n]+)", text)
        if not m:
            return None
        token = m.group(1).strip()
        return token if token and token.lower() != "null" else None

    async def _try_bootstrap(self) -> None:
        now = time.monotonic()
        with self._state_lock:
            if (
                self._last_bootstrap_attempt_ts > 0.0
                and (now - self._last_bootstrap_attempt_ts) < self._bootstrap_cooldown_sec
            ):
                return
            self._last_bootstrap_attempt_ts = now

        cmd = self._find_bootstrap_command()
        if not cmd:
            return

        def _run() -> tuple[int, str]:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60,
            )
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            return proc.returncode, out

        try:
            code, output = await asyncio.to_thread(_run)
        except Exception as e:
            logger.warning("caido_bootstrap_failed", error=str(e))
            return

        token = self._extract_token_from_bootstrap_output(output)
        if token:
            self._token = token
            logger.info("caido_bootstrap_token")
            return

        if code != 0:
            logger.warning("caido_bootstrap_exit", code=code, tail=output[-300:])

    async def _get_token(self, allow_bootstrap: bool = False) -> str | None:
        if self._token:
            return self._token

        token = await self._try_guest_login()
        if token:
            self._token = token
            self._mark_auth_success()
            return self._token

        if not allow_bootstrap:
            return None

        await self._try_bootstrap()
        if self._token:
            self._mark_auth_success()
            return self._token

        token = await self._try_guest_login()
        if token:
            self._token = token
            self._mark_auth_success()
            return self._token
        return None

    async def gql(
        self,
        query: str,
        variables: dict[str, Any] | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        token = await self._get_token(allow_bootstrap=True)
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        payload: dict[str, Any] = {"query": query}
        if variables:
            payload["variables"] = variables

        try:
            async with httpx.AsyncClient(timeout=timeout) as c:
                resp = await c.post(self._base_url(), json=payload, headers=headers)

                if resp.status_code in (401, 403):
                    self._token = None
                    fresh = await self._get_token()
                    if fresh:
                        headers["Authorization"] = f"Bearer {fresh}"
                    else:
                        headers.pop("Authorization", None)
                    resp = await c.post(self._base_url(), json=payload, headers=headers)

                return resp.json()
        except httpx.TimeoutException as e:
            logger.debug("caido_gql_timeout", error=str(e))
            return {"errors": [{"message": "Caido GraphQL request timed out. Is Caido running?"}]}
        except Exception as e:
            err = str(e).lower()
            if "connection" in err or "refused" in err:
                logger.debug("caido_unreachable", error=str(e))
            else:
                logger.error("caido_gql_error", error=str(e))
            return {"errors": [{"message": str(e)}]}

    @staticmethod
    def encode_raw_http(raw_http: str) -> str:
        normalized = raw_http.replace("\r\n", "\n").replace("\n", "\r\n")
        return base64.b64encode(normalized.encode()).decode()

    @staticmethod
    def find_fuzz_offsets(raw_http: str) -> list[dict[str, int]]:
        marker = "§FUZZ§"
        normalized = raw_http.replace("\r\n", "\n").replace("\n", "\r\n")
        encoded_bytes = normalized.encode()
        marker_bytes = marker.encode()
        marker_len = len(marker_bytes)
        placeholders: list[dict[str, int]] = []
        removed = 0
        pos = 0
        while True:
            idx = encoded_bytes.find(marker_bytes, pos)
            if idx == -1:
                break
            clean_pos = idx - removed
            placeholders.append({"start": clean_pos, "end": clean_pos})
            removed += marker_len
            pos = idx + marker_len
        return placeholders

    async def replay_raw_http(
        self,
        raw_http: str,
        host: str,
        port: int,
        is_tls: bool,
        sni: str | None = None,
    ) -> dict[str, Any]:
        """Create replay session, send request, poll until response or timeout."""
        raw_b64 = self.encode_raw_http(raw_http)
        sni_val = (sni or host).strip()
        variables: dict[str, Any] = {
            "input": {
                "requestSource": {
                    "raw": {
                        "connectionInfo": {
                            "host": host.strip(),
                            "port": int(port),
                            "isTLS": bool(is_tls),
                            "SNI": sni_val,
                        },
                        "raw": raw_b64,
                    }
                }
            }
        }
        data = await self.gql(_CREATE_REPLAY_SESSION, variables)
        if data.get("errors"):
            return data
        sess = (data.get("data") or {}).get("createReplaySession") or {}
        session = sess.get("session") or {}
        session_id = session.get("id")
        if not session_id:
            return {"errors": [{"message": "createReplaySession: no session id"}]}

        task_in = {
            "connection": {
                "host": host.strip(),
                "port": int(port),
                "isTLS": bool(is_tls),
                "SNI": sni_val,
            },
            "raw": raw_b64,
            "settings": {
                "connectionClose": True,
                "updateContentLength": True,
                "placeholders": [],
            },
        }
        st = await self.gql(
            _START_REPLAY_TASK,
            {"sessionId": str(session_id), "input": task_in},
        )
        if st.get("errors"):
            return st
        task = ((st.get("data") or {}).get("startReplayTask") or {}).get("task") or {}
        entry_id = (task.get("replayEntry") or {}).get("id")
        if not entry_id:
            return {"errors": [{"message": "startReplayTask: no replay entry id"}]}

        for _ in range(60):
            ge = await self.gql(_GET_REPLAY_ENTRY, {"id": str(entry_id)}, timeout=15.0)
            if ge.get("errors"):
                return ge
            rep = (ge.get("data") or {}).get("replayEntry") or {}
            req = rep.get("request") or {}
            resp = req.get("response") if req else None
            if resp and (resp.get("raw") is not None or resp.get("statusCode")):
                return ge
            await asyncio.sleep(0.25)
        return {"errors": [{"message": "Timeout waiting for replay response"}]}

    async def fetch_http_request_raw(self, request_id: str) -> str | None:
        """Try to load raw HTTP for a proxied request id (schema-dependent)."""
        q = """query SaberRequestRaw($id: ID!) {
          httpRequest(id: $id) {
            id
            raw
            method
            host
            path
            port
            isTls
            sni
          }
        }"""
        data = await self.gql(q, {"id": request_id})
        if data.get("errors"):
            return None
        hr = (data.get("data") or {}).get("httpRequest")
        if not isinstance(hr, dict):
            return None
        raw = hr.get("raw")
        if isinstance(raw, str) and raw:
            try:
                return base64.b64decode(raw).decode("utf-8", errors="replace")
            except Exception:
                return raw
        return None
