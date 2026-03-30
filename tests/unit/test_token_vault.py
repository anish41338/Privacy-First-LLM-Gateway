"""
Unit tests for the TokenVault — reversible PII tokenization.
"""

import pytest

from src.core.detectors.base import PIIEntity, PIIType
from src.core.vault.token_vault import TokenVault


@pytest.fixture
def vault():
    return TokenVault(ttl_seconds=3600)


@pytest.mark.asyncio
class TestTokenVault:

    async def test_store_and_retrieve(self, vault):
        token = await vault.store("john@example.com", PIIType.EMAIL)
        assert token == "[EMAIL_0]"
        original = await vault.retrieve("[EMAIL_0]")
        assert original == "john@example.com"

    async def test_idempotent_storage(self, vault):
        """Same PII text should always return the same token."""
        token1 = await vault.store("john@example.com", PIIType.EMAIL)
        token2 = await vault.store("john@example.com", PIIType.EMAIL)
        assert token1 == token2

    async def test_sequential_tokens_per_type(self, vault):
        t1 = await vault.store("a@test.com", PIIType.EMAIL)
        t2 = await vault.store("b@test.com", PIIType.EMAIL)
        assert t1 == "[EMAIL_0]"
        assert t2 == "[EMAIL_1]"

    async def test_different_types_independent_counters(self, vault):
        email_token = await vault.store("a@test.com", PIIType.EMAIL)
        ssn_token = await vault.store("123-45-6789", PIIType.SSN)
        assert email_token == "[EMAIL_0]"
        assert ssn_token == "[SSN_0]"

    async def test_retrieve_unknown_token(self, vault):
        result = await vault.retrieve("[UNKNOWN_99]")
        assert result is None

    async def test_redact_text(self, vault):
        text = "Email john@test.com and SSN 123-45-6789 here."
        entities = [
            PIIEntity(
                entity_type=PIIType.EMAIL, start=6, end=19,
                text="john@test.com", confidence=0.98, detector_name="regex",
            ),
            PIIEntity(
                entity_type=PIIType.SSN, start=28, end=39,
                text="123-45-6789", confidence=0.97, detector_name="regex",
            ),
        ]
        redacted = await vault.redact_text(text, entities)
        assert "john@test.com" not in redacted
        assert "123-45-6789" not in redacted
        assert "[EMAIL_0]" in redacted
        assert "[SSN_0]" in redacted

    async def test_reconstruct_text(self, vault):
        await vault.store("john@test.com", PIIType.EMAIL)
        await vault.store("123-45-6789", PIIType.SSN)

        llm_response = "The patient [EMAIL_0] has SSN [SSN_0]."
        reconstructed = await vault.reconstruct_text(llm_response)
        assert "john@test.com" in reconstructed
        assert "123-45-6789" in reconstructed

    async def test_vault_size(self, vault):
        assert vault.size == 0
        await vault.store("a@test.com", PIIType.EMAIL)
        assert vault.size == 1
        await vault.store("b@test.com", PIIType.EMAIL)
        assert vault.size == 2

    async def test_summary(self, vault):
        await vault.store("a@test.com", PIIType.EMAIL)
        await vault.store("b@test.com", PIIType.EMAIL)
        await vault.store("123-45-6789", PIIType.SSN)
        summary = vault.get_summary()
        assert summary["email"] == 2
        assert summary["ssn"] == 1
