"""
spaCy NER-based PII detector.

Uses spaCy's named entity recognition to detect person names,
organizations, locations, and other NER-compatible PII types.

STATUS: Phase 2 — stub implementation. Will be fully built in Phase 2.
"""

from __future__ import annotations

import time
from typing import Optional

from .base import BaseDetector, DetectionResult, PIIEntity, PIIType

# Mapping from spaCy NER labels to our PIIType enum
SPACY_LABEL_MAP = {
    "PERSON": PIIType.PERSON_NAME,
    "ORG": PIIType.ORGANIZATION,
    "GPE": PIIType.LOCATION,
    "LOC": PIIType.LOCATION,
    "DATE": PIIType.DATE_OF_BIRTH,  # needs context filtering
}


class SpacyDetector(BaseDetector):
    """
    NLP-based PII detection using spaCy's NER pipeline.

    Strengths:
      - Detects unstructured PII (names, orgs, locations)
      - Context-aware — understands sentence structure
      - Multiple language support via spaCy models

    Weaknesses:
      - Slower than regex (~5-15ms per request)
      - Requires model download (en_core_web_lg ~740MB)
      - Lower precision on short/ambiguous names
    """

    def __init__(self, model_name: str = "en_core_web_lg") -> None:
        self._model_name = model_name
        self._nlp = None

    @property
    def name(self) -> str:
        return "spacy_ner"

    @property
    def weight(self) -> float:
        return 1.0

    def is_available(self) -> bool:
        try:
            import spacy

            spacy.load(self._model_name)
            return True
        except (ImportError, OSError):
            return False

    async def initialize(self) -> None:
        """Load the spaCy model into memory."""
        # TODO: Phase 2 implementation
        # import spacy
        # self._nlp = spacy.load(self._model_name)
        pass

    async def detect(self, text: str) -> DetectionResult:
        """
        Run spaCy NER pipeline on input text.

        TODO: Phase 2 — full implementation with:
          - NER label to PIIType mapping
          - Confidence scoring from NER model
          - Context filtering (e.g., "DATE" only when near DOB indicators)
        """
        start_time = time.perf_counter()
        entities = []

        # Phase 2: Implement full spaCy NER detection
        # if self._nlp is not None:
        #     doc = self._nlp(text)
        #     for ent in doc.ents:
        #         pii_type = SPACY_LABEL_MAP.get(ent.label_)
        #         if pii_type:
        #             entities.append(PIIEntity(
        #                 entity_type=pii_type,
        #                 start=ent.start_char,
        #                 end=ent.end_char,
        #                 text=ent.text,
        #                 confidence=0.85,
        #                 detector_name=self.name,
        #             ))

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        return DetectionResult(
            entities=entities,
            detector_name=self.name,
            processing_time_ms=elapsed_ms,
        )
