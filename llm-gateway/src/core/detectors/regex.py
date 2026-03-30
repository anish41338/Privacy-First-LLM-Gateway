"""
Regex-based PII detector.

Fast, zero-dependency detection for structured PII patterns:
emails, phone numbers, SSNs, credit cards, IP addresses, URLs.

This is the baseline strategy — high precision on structured patterns,
but cannot detect unstructured PII like person names or organizations.
"""

from __future__ import annotations

import re
import time
from typing import Dict, List, Tuple

from .base import BaseDetector, DetectionResult, PIIEntity, PIIType


# Each pattern is a tuple of (compiled_regex, PIIType, confidence)
# Confidence is fixed for regex — either it matches or it doesn't,
# but some patterns are more specific than others.
PII_PATTERNS: List[Tuple[re.Pattern, PIIType, float]] = [
    # Email - high confidence, very specific pattern
    (
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
        PIIType.EMAIL,
        0.98,
    ),
    # SSN - strict format XXX-XX-XXXX
    (
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        PIIType.SSN,
        0.97,
    ),
    # SSN - no dashes, 9 consecutive digits (lower confidence — could be other numbers)
    (
        re.compile(r"\b\d{9}\b"),
        PIIType.SSN,
        0.60,
    ),
    # Credit card - Visa, MasterCard, Amex, Discover patterns
    (
        re.compile(
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|"  # Visa
            r"5[1-5][0-9]{14}|"  # MasterCard
            r"3[47][0-9]{13}|"  # Amex
            r"6(?:011|5[0-9]{2})[0-9]{12})\b"  # Discover
        ),
        PIIType.CREDIT_CARD,
        0.95,
    ),
    # Credit card with dashes or spaces
    (
        re.compile(
            r"\b(?:\d{4}[-\s]){3}\d{4}\b"
        ),
        PIIType.CREDIT_CARD,
        0.90,
    ),
    # US phone numbers - multiple formats
    (
        re.compile(
            r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"
        ),
        PIIType.PHONE,
        0.88,
    ),
    # International phone (starts with +)
    (
        re.compile(r"\+\d{1,3}[-.\s]?\d{1,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b"),
        PIIType.PHONE,
        0.85,
    ),
    # IPv4 address
    (
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        ),
        PIIType.IP_ADDRESS,
        0.92,
    ),
    # IPv6 address (simplified)
    (
        re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"),
        PIIType.IP_ADDRESS,
        0.90,
    ),
    # US Passport number (9 digits)
    (
        re.compile(r"\b[A-Z]?\d{8,9}\b"),
        PIIType.PASSPORT,
        0.40,  # Low confidence — very generic pattern
    ),
    # Date of birth patterns (MM/DD/YYYY, DD-MM-YYYY, etc.)
    (
        re.compile(
            r"\b(?:0[1-9]|1[0-2])[/\-.](?:0[1-9]|[12]\d|3[01])[/\-.]"
            r"(?:19|20)\d{2}\b"
        ),
        PIIType.DATE_OF_BIRTH,
        0.75,
    ),
    # URL with protocol
    (
        re.compile(
            r"https?://[^\s<>\"']+",
            re.IGNORECASE,
        ),
        PIIType.URL,
        0.95,
    ),
]


class RegexDetector(BaseDetector):
    """
    Pattern-based PII detection using compiled regular expressions.

    Strengths:
      - Extremely fast (sub-millisecond for most inputs)
      - High precision on structured patterns (email, SSN, credit card)
      - Zero external dependencies
      - Deterministic — same input always gives same output

    Weaknesses:
      - Cannot detect unstructured PII (names, organizations)
      - No contextual understanding — "my SSN is" vs "reference number"
      - Fixed patterns — won't catch novel formats
    """

    @property
    def name(self) -> str:
        return "regex"

    @property
    def weight(self) -> float:
        return 0.8  # Slightly lower than ML-based detectors for ensemble

    def is_available(self) -> bool:
        return True  # No external dependencies

    def _validate_credit_card(self, number: str) -> bool:
        """Luhn algorithm check for credit card numbers."""
        digits = [int(d) for d in number if d.isdigit()]
        if len(digits) < 13 or len(digits) > 19:
            return False
        checksum = 0
        for i, digit in enumerate(reversed(digits)):
            if i % 2 == 1:
                digit *= 2
                if digit > 9:
                    digit -= 9
            checksum += digit
        return checksum % 10 == 0

    def _post_validate(self, entity: PIIEntity) -> PIIEntity | None:
        """
        Apply secondary validation rules to reduce false positives.
        Returns the entity (possibly with adjusted confidence) or None to reject.
        """
        if entity.entity_type == PIIType.CREDIT_CARD:
            clean_number = entity.text.replace("-", "").replace(" ", "")
            if not self._validate_credit_card(clean_number):
                return None

        if entity.entity_type == PIIType.SSN:
            clean = entity.text.replace("-", "")
            # SSN cannot start with 000, 666, or 900-999
            area = int(clean[:3])
            if area == 0 or area == 666 or area >= 900:
                return None

        return entity

    async def detect(self, text: str) -> DetectionResult:
        """
        Scan text against all PII regex patterns.

        Applies Luhn validation for credit cards and range validation
        for SSNs to reduce false positives.
        """
        start_time = time.perf_counter()
        entities: List[PIIEntity] = []

        for pattern, pii_type, confidence in PII_PATTERNS:
            for match in pattern.finditer(text):
                entity = PIIEntity(
                    entity_type=pii_type,
                    start=match.start(),
                    end=match.end(),
                    text=match.group(),
                    confidence=confidence,
                    detector_name=self.name,
                )

                # Post-validation (Luhn check, SSN range check, etc.)
                validated = self._post_validate(entity)
                if validated is not None:
                    entities.append(validated)

        # Remove lower-confidence duplicates for overlapping matches
        entities = self._deduplicate(entities)

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        return DetectionResult(
            entities=entities,
            detector_name=self.name,
            processing_time_ms=elapsed_ms,
        )

    def _deduplicate(self, entities: List[PIIEntity]) -> List[PIIEntity]:
        """
        When multiple patterns match the same span, keep the highest
        confidence match. For overlapping (but not identical) spans,
        keep both — the ensemble layer handles cross-strategy dedup.
        """
        if not entities:
            return entities

        # Sort by start position, then by confidence descending
        entities.sort(key=lambda e: (e.start, -e.confidence))

        deduped: List[PIIEntity] = []
        for entity in entities:
            # Check if any existing entity covers the same span
            is_duplicate = False
            for existing in deduped:
                if (
                    existing.start == entity.start
                    and existing.end == entity.end
                ):
                    is_duplicate = True
                    break
            if not is_duplicate:
                deduped.append(entity)

        return deduped
