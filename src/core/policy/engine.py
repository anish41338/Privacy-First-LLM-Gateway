"""
Policy engine — loads and enforces YAML-based PII redaction policies.

Policies define per-organization or per-user rules:
  - Which PII types to redact, mask, or allow
  - Confidence thresholds per entity type
  - Allowed LLM providers
  - Rate limits

STATUS: Phase 4 — stub with default policy loading.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from src.core.detectors.base import PIIType

logger = logging.getLogger(__name__)


class RedactionAction(str, Enum):
    REDACT = "redact"  # Full replacement with token
    MASK = "mask"  # Partial masking (e.g., j***@example.com)
    ALLOW = "allow"  # Pass through unchanged
    BLOCK = "block"  # Reject the entire request


@dataclass
class PIIPolicy:
    """Policy rules for a specific PII type."""

    pii_type: PIIType
    action: RedactionAction = RedactionAction.REDACT
    confidence_threshold: float = 0.7


@dataclass
class Policy:
    """Complete policy configuration."""

    name: str = "default"
    description: str = "Default PII redaction policy"
    strategies: List[str] = field(
        default_factory=lambda: ["regex", "spacy_ner", "presidio", "transformer"]
    )
    ensemble_method: str = "weighted_vote"
    default_confidence_threshold: float = 0.7
    pii_rules: Dict[PIIType, PIIPolicy] = field(default_factory=dict)
    allowed_providers: List[str] = field(
        default_factory=lambda: ["openai", "anthropic"]
    )
    rate_limit_rpm: int = 60

    def get_action(self, pii_type: PIIType) -> RedactionAction:
        """Get the redaction action for a specific PII type."""
        rule = self.pii_rules.get(pii_type)
        if rule:
            return rule.action
        return RedactionAction.REDACT  # Default: redact everything


class PolicyEngine:
    """
    Loads and manages PII redaction policies from YAML configuration.

    TODO Phase 4: Full implementation with:
      - Per-org/per-user policy overrides
      - Hot-reload on file changes
      - Policy validation
      - Rate limit enforcement
    """

    def __init__(self, config_path: str = "./configs/default_policy.yaml") -> None:
        self._config_path = Path(config_path)
        self._policy: Optional[Policy] = None

    def load(self) -> Policy:
        """Load policy from YAML file."""
        if not self._config_path.exists():
            logger.warning(
                "Policy file not found at %s, using defaults",
                self._config_path,
            )
            self._policy = Policy()
            return self._policy

        with open(self._config_path) as f:
            raw = yaml.safe_load(f)

        self._policy = self._parse_policy(raw)
        logger.info("Loaded policy '%s' from %s", self._policy.name, self._config_path)
        return self._policy

    def _parse_policy(self, raw: Dict[str, Any]) -> Policy:
        """Parse raw YAML dict into a Policy object."""
        detection = raw.get("detection", {})
        redaction = raw.get("redaction", {})

        pii_rules = {}
        for type_name, action_str in redaction.get("pii_types", {}).items():
            try:
                pii_type = PIIType(type_name)
                action = RedactionAction(action_str)
                pii_rules[pii_type] = PIIPolicy(
                    pii_type=pii_type, action=action
                )
            except ValueError:
                logger.warning("Unknown PII type or action in policy: %s=%s", type_name, action_str)

        return Policy(
            name=raw.get("name", "default"),
            description=raw.get("description", ""),
            strategies=detection.get("strategies", ["regex"]),
            ensemble_method=detection.get("ensemble_method", "weighted_vote"),
            default_confidence_threshold=detection.get("confidence_threshold", 0.7),
            pii_rules=pii_rules,
            allowed_providers=raw.get("allowed_providers", ["openai", "anthropic"]),
            rate_limit_rpm=raw.get("rate_limit_rpm", 60),
        )

    @property
    def current_policy(self) -> Policy:
        if self._policy is None:
            return self.load()
        return self._policy
