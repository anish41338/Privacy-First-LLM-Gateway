"""
PII Interceptor — the core request/response processing pipeline.

Orchestrates: detect PII → redact → forward to LLM → reconstruct PII.
This is the middleware that ties detection, vault, and forwarding together.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from src.core.detectors.base import DetectionResult, PIIEntity
from src.core.detectors.ensemble import EnsembleDetector
from src.core.vault.token_vault import TokenVault

logger = logging.getLogger(__name__)


@dataclass
class InterceptionResult:
    """Metadata from a single interception pass."""

    original_text: str
    sanitized_text: str
    entities_found: List[PIIEntity]
    detection_time_ms: float
    redaction_time_ms: float

    @property
    def total_time_ms(self) -> float:
        return self.detection_time_ms + self.redaction_time_ms

    @property
    def pii_summary(self) -> Dict[str, int]:
        summary: Dict[str, int] = {}
        for e in self.entities_found:
            key = e.entity_type.value
            summary[key] = summary.get(key, 0) + 1
        return summary


class PIIInterceptor:
    """
    Processes text through the PII detection → redaction → reconstruction pipeline.

    Usage:
        interceptor = PIIInterceptor(ensemble, vault)

        # On request (client → LLM)
        result = await interceptor.sanitize(user_prompt)
        # result.sanitized_text is safe to send to LLM

        # On response (LLM → client)
        original_response = await interceptor.reconstruct(llm_response)
    """

    def __init__(
        self,
        detector: EnsembleDetector,
        vault: TokenVault,
    ) -> None:
        self._detector = detector
        self._vault = vault

    async def sanitize(self, text: str) -> InterceptionResult:
        """
        Detect and redact PII from input text.

        Steps:
          1. Run ensemble detection
          2. Filter entities below confidence threshold
          3. Store PII in vault and replace with tokens
        """
        # Step 1: Detect
        detect_start = time.perf_counter()
        detection_result = await self._detector.detect(text)
        detect_ms = (time.perf_counter() - detect_start) * 1000

        # Step 2: Redact
        redact_start = time.perf_counter()
        sanitized = await self._vault.redact_text(
            text, detection_result.entities
        )
        redact_ms = (time.perf_counter() - redact_start) * 1000

        logger.info(
            "Sanitized text: found %d PII entities in %.1fms",
            detection_result.entity_count,
            detect_ms + redact_ms,
        )

        return InterceptionResult(
            original_text=text,
            sanitized_text=sanitized,
            entities_found=detection_result.entities,
            detection_time_ms=detect_ms,
            redaction_time_ms=redact_ms,
        )

    async def reconstruct(self, text: str) -> str:
        """
        Replace vault tokens in LLM response with original PII.
        """
        return await self._vault.reconstruct_text(text)

    async def process_messages(
        self, messages: List[Dict[str, Any]]
    ) -> tuple[List[Dict[str, Any]], List[InterceptionResult]]:
        """
        Process a list of chat messages (OpenAI format).
        Returns sanitized messages and interception metadata.
        """
        sanitized_messages = []
        all_results = []

        for message in messages:
            content = message.get("content", "")
            if isinstance(content, str) and content.strip():
                result = await self.sanitize(content)
                sanitized_messages.append(
                    {**message, "content": result.sanitized_text}
                )
                all_results.append(result)
            else:
                sanitized_messages.append(message)

        return sanitized_messages, all_results
