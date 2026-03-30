"""
Ensemble PII detector — aggregates results from multiple strategies.

Supports three aggregation modes:
  - majority_vote: entity is accepted if ≥50% of detectors agree
  - weighted_vote: entity is accepted if weighted confidence exceeds threshold
  - any: entity is accepted if any single detector finds it

This is where the real value of the multi-strategy approach lives.
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

from src.utils.config import EnsembleMethod

from .base import BaseDetector, DetectionResult, PIIEntity, PIIType


class EnsembleDetector:
    """
    Combines multiple PII detection strategies into a single unified result.

    The ensemble runs all available detectors in parallel, merges overlapping
    entities, and applies the configured voting strategy to produce a final
    high-confidence entity set.
    """

    def __init__(
        self,
        detectors: List[BaseDetector],
        method: EnsembleMethod = EnsembleMethod.WEIGHTED_VOTE,
        confidence_threshold: float = 0.7,
    ) -> None:
        self._detectors = [d for d in detectors if d.is_available()]
        self._method = method
        self._threshold = confidence_threshold

    @property
    def active_detectors(self) -> List[str]:
        return [d.name for d in self._detectors]

    async def initialize(self) -> None:
        """Initialize all available detectors."""
        await asyncio.gather(
            *(d.initialize() for d in self._detectors)
        )

    async def shutdown(self) -> None:
        """Shutdown all detectors."""
        await asyncio.gather(
            *(d.shutdown() for d in self._detectors)
        )

    async def detect(self, text: str) -> DetectionResult:
        """
        Run all detectors in parallel and merge results.

        Returns a single DetectionResult with deduplicated, voted entities.
        """
        start_time = time.perf_counter()

        # Run all detectors concurrently
        individual_results: List[DetectionResult] = await asyncio.gather(
            *(d.detect(text) for d in self._detectors)
        )

        # Collect all entities from all detectors
        all_entities: List[PIIEntity] = []
        per_detector_times: Dict[str, float] = {}

        for result in individual_results:
            all_entities.extend(result.entities)
            per_detector_times[result.detector_name] = result.processing_time_ms

        # Merge overlapping entities and apply voting
        merged = self._merge_entities(all_entities)

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        return DetectionResult(
            entities=merged,
            detector_name="ensemble",
            processing_time_ms=elapsed_ms,
        )

    def _merge_entities(self, entities: List[PIIEntity]) -> List[PIIEntity]:
        """
        Merge overlapping entities from different detectors.

        Groups entities by overlapping spans, then applies the voting
        strategy to decide which groups to keep.
        """
        if not entities:
            return []

        # Sort by start position
        entities.sort(key=lambda e: (e.start, e.end))

        # Group overlapping entities
        groups: List[List[PIIEntity]] = []
        current_group: List[PIIEntity] = [entities[0]]

        for entity in entities[1:]:
            # Check overlap with any entity in current group
            if any(entity.overlaps(e) for e in current_group):
                current_group.append(entity)
            else:
                groups.append(current_group)
                current_group = [entity]
        groups.append(current_group)

        # Apply voting strategy to each group
        merged: List[PIIEntity] = []
        for group in groups:
            winner = self._vote(group)
            if winner is not None:
                merged.append(winner)

        return merged

    def _vote(self, group: List[PIIEntity]) -> Optional[PIIEntity]:
        """
        Apply the configured voting strategy to a group of overlapping entities.

        Returns the winning entity or None if the group doesn't pass the threshold.
        """
        if self._method == EnsembleMethod.ANY:
            # Accept if any detector found it — pick highest confidence
            best = max(group, key=lambda e: e.confidence)
            if best.confidence >= self._threshold:
                return self._create_ensemble_entity(best, group)
            return None

        if self._method == EnsembleMethod.MAJORITY_VOTE:
            # Count unique detectors in this group
            unique_detectors = set(e.detector_name for e in group)
            total_detectors = len(self._detectors)
            if len(unique_detectors) >= (total_detectors / 2):
                best = max(group, key=lambda e: e.confidence)
                return self._create_ensemble_entity(best, group)
            return None

        if self._method == EnsembleMethod.WEIGHTED_VOTE:
            # Compute weighted confidence
            total_weight = sum(
                d.weight for d in self._detectors
            )
            weighted_sum = 0.0
            for entity in group:
                detector = next(
                    (d for d in self._detectors if d.name == entity.detector_name),
                    None,
                )
                if detector:
                    weighted_sum += entity.confidence * detector.weight

            weighted_confidence = weighted_sum / total_weight if total_weight > 0 else 0
            if weighted_confidence >= self._threshold:
                best = max(group, key=lambda e: e.confidence)
                return self._create_ensemble_entity(best, group, weighted_confidence)
            return None

        return None

    def _create_ensemble_entity(
        self,
        best: PIIEntity,
        group: List[PIIEntity],
        override_confidence: Optional[float] = None,
    ) -> PIIEntity:
        """Create a single ensemble entity from a group."""
        detectors_agreed = list(set(e.detector_name for e in group))
        return PIIEntity(
            entity_type=best.entity_type,
            start=best.start,
            end=best.end,
            text=best.text,
            confidence=override_confidence or best.confidence,
            detector_name=f"ensemble({','.join(detectors_agreed)})",
        )
