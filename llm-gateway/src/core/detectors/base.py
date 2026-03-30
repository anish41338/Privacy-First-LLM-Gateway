"""
Abstract base class defining the detector interface.
All PII detection strategies implement this contract.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import List


class PIIType(str, Enum):
    """Supported PII entity types."""

    EMAIL = "email"
    PHONE = "phone"
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    IP_ADDRESS = "ip_address"
    PERSON_NAME = "person_name"
    ORGANIZATION = "organization"
    LOCATION = "location"
    DATE_OF_BIRTH = "date_of_birth"
    PASSPORT = "passport"
    DRIVERS_LICENSE = "drivers_license"
    BANK_ACCOUNT = "bank_account"
    MEDICAL_RECORD = "medical_record"
    URL = "url"
    USERNAME = "username"


@dataclass
class PIIEntity:
    """A single detected PII entity within text."""

    entity_type: PIIType
    start: int  # character offset start (inclusive)
    end: int  # character offset end (exclusive)
    text: str  # the matched PII text
    confidence: float  # 0.0 - 1.0
    detector_name: str  # which strategy found it

    def overlaps(self, other: PIIEntity) -> bool:
        """Check if two entities have overlapping spans."""
        return self.start < other.end and other.start < self.end

    def __repr__(self) -> str:
        return (
            f"PIIEntity(type={self.entity_type.value}, "
            f"text='{self.text[:10]}...', "
            f"confidence={self.confidence:.2f}, "
            f"detector={self.detector_name})"
        )


@dataclass
class DetectionResult:
    """Result from a single detector run."""

    entities: List[PIIEntity] = field(default_factory=list)
    detector_name: str = ""
    processing_time_ms: float = 0.0

    @property
    def entity_count(self) -> int:
        return len(self.entities)

    def entities_by_type(self, pii_type: PIIType) -> List[PIIEntity]:
        return [e for e in self.entities if e.entity_type == pii_type]


class BaseDetector(ABC):
    """
    Abstract base class for PII detection strategies.

    Every detector must implement:
      - name: unique identifier for this strategy
      - detect(): scan text and return found PII entities
      - is_available(): check if dependencies are installed
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique identifier for this detection strategy."""
        ...

    @property
    def weight(self) -> float:
        """
        Weight for ensemble voting (higher = more trusted).
        Override in subclasses to adjust ensemble influence.
        """
        return 1.0

    @abstractmethod
    async def detect(self, text: str) -> DetectionResult:
        """
        Scan text for PII entities.

        Args:
            text: The input string to analyze.

        Returns:
            DetectionResult containing all found PII entities.
        """
        ...

    @abstractmethod
    def is_available(self) -> bool:
        """
        Check whether this detector's dependencies are installed
        and the detector is ready to use.
        """
        ...

    async def initialize(self) -> None:
        """
        Optional async initialization (load models, warm up caches).
        Called once during application startup.
        """
        pass

    async def shutdown(self) -> None:
        """Optional cleanup on application shutdown."""
        pass
