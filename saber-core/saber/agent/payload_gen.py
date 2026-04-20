"""AIPayloadGenerator — Contextual payload generation using LLMs with validation."""

from __future__ import annotations
import structlog
from typing import Optional

from saber.ai.router import AIRouter
from saber.ai.base import Message

logger = structlog.get_logger()

class AIPayloadGenerator:
    """Generates custom payloads based on technical context and vulnerability type."""
    
    def __init__(self, router: AIRouter):
        self.router = router

    async def generate_payload(self, context: str, vuln_type: str) -> Optional[str]:
        """
        Query LLM to generate a specific payload for a confirmed/suspected vuln.
        """
        prompt = f"""
[ADVANCED OFFENSIVE SECURITY PAYLOAD GENERATION]
You are a senior penetration tester. Given the technical context below, generate a HIGH-SUCCESS UNFILTERED payload for the specified vulnerability type.

VULNERABILITY: {vuln_type}
TECHNICAL CONTEXT:
{context}

REQUIREMENTS:
1. Provide ONLY the raw payload string.
2. No explanations, no markdown blocks.
3. The payload must be contextual to the error message or endpoint behavior described.
4. If it's SSTI, try common engine-specific escapes.
5. If it's SQLi, try to extract current database user.

PAYLOAD:
"""
        try:
            response = await self.router.generate([Message(role="user", content=prompt)])
            payload = response.content.strip()
            
            # Basic sanitization / Validation
            if self._validate_payload(payload):
                return payload
        except Exception as e:
            logger.error("payload_generation_failed", error=str(e))
        
        return None

    def _validate_payload(self, payload: str) -> bool:
        """
        Basic syntax and safety check for the generated payload.
        """
        if not payload or len(payload) > 1024:
            return False
        
        # Avoid obvious hallucinations or placeholder text
        bad_patterns = ["<insert", "YOUR_PAYLOAD", "REPLACE_ME"]
        if any(p in payload for p in bad_patterns):
            return False
            
        return True

class PayloadValidator:
    """Verifies if a payload actually triggers the desired effect."""
    
    @staticmethod
    def is_success(response_text: str, vuln_type: str) -> bool:
        """Analyze response to confirm exploit success."""
        if vuln_type == "ssti":
            # Check for math results or known env indicators
            return "49" in response_text or "config.items" in response_text
        if vuln_type == "sqli":
            return "database_version" in response_text.lower() or "root@" in response_text
        # Default heuristic
        return False
