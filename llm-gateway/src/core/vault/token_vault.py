"""
Reversible Token Vault — the core of the privacy gateway.

Replaces detected PII with deterministic, reversible placeholder tokens
(e.g., "john@example.com" → "[EMAIL_0]") and reconstructs them in
LLM responses.

Design decisions:
  - Per-request vault instances prevent cross-request PII leakage
  - Tokens are sequential per type for readability in sanitized text
  - TTL-based expiry ensures PII doesn't persist in memory
  - Thread-safe via asyncio locks (not threading locks — we're async)
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from src.core.detectors.base import PIIEntity, PIIType


@dataclass
class VaultEntry:
    """A single PII ↔ token mapping with metadata."""

    original_text: str
    token: str
    pii_type: PIIType
    created_at: float = field(default_factory=time.time)
    ttl_seconds: int = 3600

    @property
    def is_expired(self) -> bool:
        return (time.time() - self.created_at) > self.ttl_seconds


class TokenVault:
    """
    Bidirectional PII ↔ token mapping with TTL expiry.

    Each vault instance is scoped to a single request lifecycle.
    Tokens follow the pattern: [TYPE_N] where N is a sequential counter.

    Example:
        vault = TokenVault(ttl_seconds=3600)
        token = vault.store("john@example.com", PIIType.EMAIL)
        # token = "[EMAIL_0]"
        original = vault.retrieve("[EMAIL_0]")
        # original = "john@example.com"
    """

    def __init__(self, ttl_seconds: int = 3600) -> None:
        self._ttl = ttl_seconds
        # Forward map: original_text → VaultEntry
        self._forward: Dict[str, VaultEntry] = {}
        # Reverse map: token → VaultEntry
        self._reverse: Dict[str, VaultEntry] = {}
        # Counter per PII type for sequential token naming
        self._counters: Dict[PIIType, int] = {}
        self._lock = asyncio.Lock()

    def _generate_token(self, pii_type: PIIType) -> str:
        """Generate the next sequential token for a PII type."""
        count = self._counters.get(pii_type, 0)
        self._counters[pii_type] = count + 1
        return f"[{pii_type.value.upper()}_{count}]"

    async def store(self, original_text: str, pii_type: PIIType) -> str:
        """
        Store PII and return its replacement token.

        If the same text was already stored, returns the existing token
        (idempotent — "john@example.com" always maps to the same token
        within a single vault instance).
        """
        async with self._lock:
            # Check if already stored (idempotent)
            if original_text in self._forward:
                entry = self._forward[original_text]
                if not entry.is_expired:
                    return entry.token

            token = self._generate_token(pii_type)
            entry = VaultEntry(
                original_text=original_text,
                token=token,
                pii_type=pii_type,
                ttl_seconds=self._ttl,
            )

            self._forward[original_text] = entry
            self._reverse[token] = entry

            return token

    async def retrieve(self, token: str) -> Optional[str]:
        """
        Retrieve original PII from a token.
        Returns None if the token is unknown or expired.
        """
        async with self._lock:
            entry = self._reverse.get(token)
            if entry is None:
                return None
            if entry.is_expired:
                # Clean up expired entry
                self._forward.pop(entry.original_text, None)
                self._reverse.pop(token, None)
                return None
            return entry.original_text

    async def redact_text(
        self, text: str, entities: List[PIIEntity]
    ) -> str:
        """
        Replace all detected PII entities in text with vault tokens.

        Processes entities from right-to-left to preserve character offsets.
        """
        # Sort entities by start position descending (right to left)
        sorted_entities = sorted(entities, key=lambda e: e.start, reverse=True)

        redacted = text
        for entity in sorted_entities:
            token = await self.store(entity.text, entity.entity_type)
            redacted = redacted[: entity.start] + token + redacted[entity.end :]

        return redacted

    async def reconstruct_text(self, text: str) -> str:
        """
        Replace all vault tokens in text with original PII.

        Used on LLM responses to put PII back before returning to client.
        """
        result = text
        async with self._lock:
            for token, entry in self._reverse.items():
                if not entry.is_expired and token in result:
                    result = result.replace(token, entry.original_text)
        return result

    async def cleanup_expired(self) -> int:
        """Remove expired entries. Returns count of entries removed."""
        async with self._lock:
            expired_tokens = [
                token
                for token, entry in self._reverse.items()
                if entry.is_expired
            ]
            for token in expired_tokens:
                entry = self._reverse.pop(token)
                self._forward.pop(entry.original_text, None)
            return len(expired_tokens)

    @property
    def size(self) -> int:
        return len(self._reverse)

    def get_summary(self) -> Dict[str, int]:
        """Return count of stored entities by PII type."""
        summary: Dict[str, int] = {}
        for entry in self._reverse.values():
            key = entry.pii_type.value
            summary[key] = summary.get(key, 0) + 1
        return summary
