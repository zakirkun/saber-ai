"""UserInputProtocol — handle interactive user input during agent execution."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Awaitable

import structlog

logger = structlog.get_logger()


class InputType(str, Enum):
    CAPTCHA = "captcha"
    TOTP = "totp"
    PASSWORD = "password"
    OTP = "otp"
    CONFIRM = "confirm"
    TEXT = "text"


@dataclass
class UserInputRequest:
    input_type: InputType
    prompt: str
    target_url: str = ""
    timeout: float = 300.0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class UserInputResponse:
    value: str = ""
    cancelled: bool = False
    timed_out: bool = False


class UserInputProtocol:
    """Manages interactive input requests from agent to user.

    The protocol uses an async callback system:
    - Agent requests input via `request_input()`
    - UI layer (TUI or CLI) receives the request via callback
    - User provides input which is returned to the agent
    """

    def __init__(self) -> None:
        self._callback: Callable[[UserInputRequest], Awaitable[UserInputResponse]] | None = None
        self._pending: asyncio.Event | None = None
        self._last_response: UserInputResponse | None = None

    def set_callback(
        self,
        callback: Callable[[UserInputRequest], Awaitable[UserInputResponse]],
    ) -> None:
        self._callback = callback

    async def request_input(self, request: UserInputRequest) -> UserInputResponse:
        if not self._callback:
            logger.warning("no_input_callback", type=request.input_type.value)
            return UserInputResponse(cancelled=True)

        logger.info(
            "user_input_requested",
            type=request.input_type.value,
            prompt=request.prompt[:80],
        )

        try:
            response = await asyncio.wait_for(
                self._callback(request),
                timeout=request.timeout,
            )
            if response.cancelled:
                logger.info("user_input_cancelled", type=request.input_type.value)
            else:
                logger.info("user_input_received", type=request.input_type.value)
            return response
        except asyncio.TimeoutError:
            logger.warning("user_input_timeout", type=request.input_type.value)
            return UserInputResponse(timed_out=True)
        except Exception as exc:
            logger.error("user_input_error", error=str(exc))
            return UserInputResponse(cancelled=True)

    async def request_captcha(self, target_url: str = "", prompt: str = "") -> str:
        resp = await self.request_input(UserInputRequest(
            input_type=InputType.CAPTCHA,
            prompt=prompt or "Please solve the CAPTCHA and enter the result:",
            target_url=target_url,
        ))
        return resp.value if not resp.cancelled and not resp.timed_out else ""

    async def request_totp(self, target_url: str = "", prompt: str = "") -> str:
        resp = await self.request_input(UserInputRequest(
            input_type=InputType.TOTP,
            prompt=prompt or "Enter the TOTP/2FA code:",
            target_url=target_url,
            timeout=120.0,
        ))
        return resp.value if not resp.cancelled and not resp.timed_out else ""

    async def request_password(self, target_url: str = "", prompt: str = "") -> str:
        resp = await self.request_input(UserInputRequest(
            input_type=InputType.PASSWORD,
            prompt=prompt or "Enter the password:",
            target_url=target_url,
        ))
        return resp.value if not resp.cancelled and not resp.timed_out else ""

    async def request_confirmation(self, prompt: str) -> bool:
        resp = await self.request_input(UserInputRequest(
            input_type=InputType.CONFIRM,
            prompt=prompt,
            timeout=60.0,
        ))
        if resp.cancelled or resp.timed_out:
            return False
        return resp.value.lower() in ("y", "yes", "true", "1", "confirm")


async def cli_input_callback(request: UserInputRequest) -> UserInputResponse:
    """Fallback callback for CLI mode — reads from stdin."""
    try:
        print(f"\n[INPUT REQUIRED] ({request.input_type.value})")
        if request.target_url:
            print(f"  URL: {request.target_url}")
        value = await asyncio.to_thread(input, f"  {request.prompt} ")
        return UserInputResponse(value=value.strip())
    except (EOFError, KeyboardInterrupt):
        return UserInputResponse(cancelled=True)
