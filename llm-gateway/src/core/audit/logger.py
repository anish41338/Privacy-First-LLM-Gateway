"""
Structured audit logger for compliance tracking.

Logs every request's PII detection metadata WITHOUT storing actual PII values.
Uses SQLite for queryable audit trail.

STATUS: Phase 4 — stub with basic logging structure.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class AuditEntry:
    """A single audit log entry."""

    request_id: str
    timestamp: float
    pii_types_detected: List[str]
    entity_count: int
    detectors_used: List[str]
    detection_time_ms: float
    redaction_time_ms: float
    model_requested: str
    provider: str
    user_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "timestamp": self.timestamp,
            "pii_types_detected": self.pii_types_detected,
            "entity_count": self.entity_count,
            "detectors_used": self.detectors_used,
            "detection_time_ms": round(self.detection_time_ms, 2),
            "redaction_time_ms": round(self.redaction_time_ms, 2),
            "model_requested": self.model_requested,
            "provider": self.provider,
            "user_id": self.user_id,
        }


class AuditLogger:
    """
    Compliance-focused audit trail.

    Records WHAT was detected (types, counts, confidence ranges)
    but NEVER the actual PII values.

    TODO Phase 4: Full implementation with:
      - SQLite storage via aiosqlite
      - Query API for compliance reports
      - Retention policies (auto-purge after N days)
      - Export to CSV/JSON
    """

    def __init__(self, db_path: str = "./data/audit.db") -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)

    async def initialize(self) -> None:
        """Create audit tables if they don't exist."""
        # TODO: Phase 4 — aiosqlite table creation
        logger.info("Audit logger initialized (db: %s)", self._db_path)

    async def log(self, entry: AuditEntry) -> None:
        """Record an audit entry."""
        # For now, log to stdout in structured format
        logger.info(
            "AUDIT | req=%s entities=%d types=%s detectors=%s detect_ms=%.1f",
            entry.request_id,
            entry.entity_count,
            entry.pii_types_detected,
            entry.detectors_used,
            entry.detection_time_ms,
        )
        # TODO: Phase 4 — insert into SQLite

    @staticmethod
    def create_entry(
        interception_results: list,
        model: str,
        provider: str,
        user_id: Optional[str] = None,
    ) -> AuditEntry:
        """Create an audit entry from interception results."""
        all_types = set()
        total_entities = 0
        total_detect_ms = 0.0
        total_redact_ms = 0.0
        all_detectors = set()

        for result in interception_results:
            for entity in result.entities_found:
                all_types.add(entity.entity_type.value)
                all_detectors.add(entity.detector_name)
            total_entities += len(result.entities_found)
            total_detect_ms += result.detection_time_ms
            total_redact_ms += result.redaction_time_ms

        return AuditEntry(
            request_id=str(uuid.uuid4()),
            timestamp=time.time(),
            pii_types_detected=sorted(all_types),
            entity_count=total_entities,
            detectors_used=sorted(all_detectors),
            detection_time_ms=total_detect_ms,
            redaction_time_ms=total_redact_ms,
            model_requested=model,
            provider=provider,
            user_id=user_id,
        )
