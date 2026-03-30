"""
Microsoft Presidio-based PII detector.

Presidio is a production-grade PII detection engine with 20+ built-in
entity recognizers. We use it as one strategy in our ensemble.

STATUS: Phase 2 — stub implementation.
"""

from __future__ import annotations

import time

from .base import BaseDetector, DetectionResult, PIIEntity, PIIType

PRESIDIO_TYPE_MAP = {
    "EMAIL_ADDRESS": PIIType.EMAIL,
    "PHONE_NUMBER": PIIType.PHONE,
    "US_SSN": PIIType.SSN,
    "CREDIT_CARD": PIIType.CREDIT_CARD,
    "IP_ADDRESS": PIIType.IP_ADDRESS,
    "PERSON": PIIType.PERSON_NAME,
    "ORGANIZATION": PIIType.ORGANIZATION,
    "LOCATION": PIIType.LOCATION,
    "US_PASSPORT": PIIType.PASSPORT,
    "US_DRIVER_LICENSE": PIIType.DRIVERS_LICENSE,
    "US_BANK_NUMBER": PIIType.BANK_ACCOUNT,
    "MEDICAL_LICENSE": PIIType.MEDICAL_RECORD,
    "DATE_TIME": PIIType.DATE_OF_BIRTH,
    "URL": PIIType.URL,
}


class PresidioDetector(BaseDetector):
    """
    PII detection using Microsoft Presidio Analyzer.

    Strengths:
      - 20+ built-in recognizers (US-focused but extensible)
      - NLP + regex + checksum hybrid approach
      - Context-enhanced detection (surrounding words boost/lower confidence)
      - Production battle-tested

    Weaknesses:
      - Heavier dependency footprint
      - Slower than pure regex (~10-30ms)
      - US-centric defaults (needs configuration for other locales)
    """

    def __init__(self, languages: list[str] | None = None) -> None:
        self._languages = languages or ["en"]
        self._analyzer = None

    @property
    def name(self) -> str:
        return "presidio"

    @property
    def weight(self) -> float:
        return 1.2  # Highest weight — most comprehensive

    def is_available(self) -> bool:
        try:
            from presidio_analyzer import AnalyzerEngine

            return True
        except ImportError:
            return False

    async def initialize(self) -> None:
        """Initialize Presidio analyzer engine."""
        # TODO: Phase 2
        # from presidio_analyzer import AnalyzerEngine
        # self._analyzer = AnalyzerEngine()
        pass

    async def detect(self, text: str) -> DetectionResult:
        """
        Run Presidio analysis on input text.

        TODO: Phase 2 — full implementation with:
          - AnalyzerEngine.analyze() call
          - Type mapping to PIIType enum
          - Configurable entity list and language
        """
        start_time = time.perf_counter()
        entities = []

        # Phase 2: Full Presidio implementation
        # if self._analyzer:
        #     results = self._analyzer.analyze(
        #         text=text,
        #         language="en",
        #     )
        #     for result in results:
        #         pii_type = PRESIDIO_TYPE_MAP.get(result.entity_type)
        #         if pii_type:
        #             entities.append(PIIEntity(
        #                 entity_type=pii_type,
        #                 start=result.start,
        #                 end=result.end,
        #                 text=text[result.start:result.end],
        #                 confidence=result.score,
        #                 detector_name=self.name,
        #             ))

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        return DetectionResult(
            entities=entities,
            detector_name=self.name,
            processing_time_ms=elapsed_ms,
        )
