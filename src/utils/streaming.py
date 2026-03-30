"""
SSE streaming utilities for handling OpenAI's stream=true mode.

Implements sentence-level buffering to enable PII detection on
complete sentences while maintaining low-latency streaming.

STATUS: Phase 3 — stub with basic utilities.
"""

from __future__ import annotations

import re
from typing import AsyncIterator, List

# Sentence boundary detection regex
SENTENCE_BOUNDARY = re.compile(r"(?<=[.!?])\s+")


class StreamBuffer:
    """
    Accumulates SSE tokens into complete sentences for PII scanning.

    The challenge: PII detection needs complete text (you can't detect
    "john@example.com" if "john@" arrives in one chunk and "example.com"
    in the next). But streaming needs low latency.

    Solution: Buffer tokens until we hit a sentence boundary, scan the
    complete sentence for PII, then flush.

    TODO Phase 3: Full implementation with:
      - Configurable flush strategies (sentence, fixed-window, hybrid)
      - Partial PII pattern detection (email prefix heuristic)
      - Latency-bounded flushing (flush after N ms regardless)
      - Metrics tracking (buffer depth, flush frequency)
    """

    def __init__(self, max_buffer_tokens: int = 50) -> None:
        self._buffer: List[str] = []
        self._max_tokens = max_buffer_tokens

    def add_token(self, token: str) -> str | None:
        """
        Add a token to the buffer.

        Returns the complete sentence if a boundary is detected,
        or None if still accumulating.
        """
        self._buffer.append(token)
        accumulated = "".join(self._buffer)

        # Check for sentence boundary
        if SENTENCE_BOUNDARY.search(accumulated):
            self._buffer.clear()
            return accumulated

        # Force flush if buffer exceeds max
        if len(self._buffer) >= self._max_tokens:
            self._buffer.clear()
            return accumulated

        return None

    def flush(self) -> str | None:
        """Force flush remaining buffer content."""
        if not self._buffer:
            return None
        content = "".join(self._buffer)
        self._buffer.clear()
        return content

    @property
    def is_empty(self) -> bool:
        return len(self._buffer) == 0
