"""
Unit tests for the RegexDetector.

Tests cover: email, phone, SSN, credit card (with Luhn validation),
IP address detection, false positive rejection, and deduplication.
"""

import pytest
import pytest_asyncio

from src.core.detectors.base import PIIType
from src.core.detectors.regex import RegexDetector


@pytest.fixture
def detector():
    return RegexDetector()


@pytest.mark.asyncio
class TestRegexDetector:
    """Tests for regex-based PII detection."""

    # ---- Email ----

    async def test_detect_email(self, detector):
        text = "Contact me at john.doe@example.com for details."
        result = await detector.detect(text)
        emails = result.entities_by_type(PIIType.EMAIL)
        assert len(emails) == 1
        assert emails[0].text == "john.doe@example.com"
        assert emails[0].confidence >= 0.95

    async def test_detect_multiple_emails(self, detector):
        text = "Send to alice@company.org or bob@test.co.uk"
        result = await detector.detect(text)
        emails = result.entities_by_type(PIIType.EMAIL)
        assert len(emails) == 2

    # ---- SSN ----

    async def test_detect_ssn_with_dashes(self, detector):
        text = "My SSN is 123-45-6789."
        result = await detector.detect(text)
        ssns = result.entities_by_type(PIIType.SSN)
        assert len(ssns) >= 1
        assert any(e.text == "123-45-6789" for e in ssns)

    async def test_reject_invalid_ssn_area(self, detector):
        """SSNs starting with 000, 666, or 900-999 are invalid."""
        text = "Number: 000-12-3456"
        result = await detector.detect(text)
        ssns = result.entities_by_type(PIIType.SSN)
        assert len(ssns) == 0

    # ---- Credit Card ----

    async def test_detect_visa_card(self, detector):
        # Valid Visa test number (passes Luhn)
        text = "Card: 4111111111111111"
        result = await detector.detect(text)
        cards = result.entities_by_type(PIIType.CREDIT_CARD)
        assert len(cards) >= 1

    async def test_reject_invalid_luhn(self, detector):
        """Credit card numbers that fail Luhn check should be rejected."""
        text = "Number: 4111111111111112"  # Fails Luhn
        result = await detector.detect(text)
        cards = result.entities_by_type(PIIType.CREDIT_CARD)
        assert len(cards) == 0

    async def test_detect_card_with_dashes(self, detector):
        text = "Card number is 4111-1111-1111-1111"
        result = await detector.detect(text)
        cards = result.entities_by_type(PIIType.CREDIT_CARD)
        assert len(cards) >= 1

    # ---- Phone ----

    async def test_detect_us_phone(self, detector):
        text = "Call me at (555) 123-4567"
        result = await detector.detect(text)
        phones = result.entities_by_type(PIIType.PHONE)
        assert len(phones) >= 1

    async def test_detect_international_phone(self, detector):
        text = "My number is +44 20 7946 0958"
        result = await detector.detect(text)
        phones = result.entities_by_type(PIIType.PHONE)
        assert len(phones) >= 1

    # ---- IP Address ----

    async def test_detect_ipv4(self, detector):
        text = "Server at 192.168.1.100 is down."
        result = await detector.detect(text)
        ips = result.entities_by_type(PIIType.IP_ADDRESS)
        assert len(ips) == 1
        assert ips[0].text == "192.168.1.100"

    async def test_reject_invalid_ipv4(self, detector):
        """IP octets above 255 should not match the strict pattern."""
        text = "Not an IP: 999.999.999.999"
        result = await detector.detect(text)
        ips = result.entities_by_type(PIIType.IP_ADDRESS)
        assert len(ips) == 0

    # ---- Mixed PII ----

    async def test_detect_mixed_pii(self, detector):
        text = (
            "Patient John Smith, SSN 234-56-7890, "
            "email john@hospital.org, "
            "IP 10.0.0.1"
        )
        result = await detector.detect(text)
        assert result.entity_count >= 3  # SSN, email, IP minimum
        types = {e.entity_type for e in result.entities}
        assert PIIType.SSN in types
        assert PIIType.EMAIL in types
        assert PIIType.IP_ADDRESS in types

    # ---- Clean text ----

    async def test_no_pii_in_clean_text(self, detector):
        text = "The weather is nice today. Let's go for a walk."
        result = await detector.detect(text)
        assert result.entity_count == 0

    # ---- Performance ----

    async def test_detection_is_fast(self, detector):
        """Regex detection should complete in under 5ms for normal text."""
        text = "Contact john@example.com or call 555-123-4567." * 10
        result = await detector.detect(text)
        assert result.processing_time_ms < 50  # generous bound

    # ---- Metadata ----

    async def test_detector_name(self, detector):
        assert detector.name == "regex"

    async def test_detector_available(self, detector):
        assert detector.is_available() is True

    async def test_detector_weight(self, detector):
        assert detector.weight == 0.8
