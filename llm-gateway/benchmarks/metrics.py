"""
Benchmark metrics — precision, recall, F1, latency calculators.

STATUS: Phase 5 — stub with metric function signatures.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

import numpy as np


@dataclass
class EntityMetrics:
    """Precision/recall/F1 for a single entity type."""

    entity_type: str
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_positives + self.false_negatives
        return self.true_positives / denom if denom > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0


@dataclass
class LatencyMetrics:
    """Latency statistics from benchmark runs."""

    values_ms: List[float]

    @property
    def p50(self) -> float:
        return float(np.percentile(self.values_ms, 50)) if self.values_ms else 0.0

    @property
    def p95(self) -> float:
        return float(np.percentile(self.values_ms, 95)) if self.values_ms else 0.0

    @property
    def p99(self) -> float:
        return float(np.percentile(self.values_ms, 99)) if self.values_ms else 0.0

    @property
    def mean(self) -> float:
        return float(np.mean(self.values_ms)) if self.values_ms else 0.0


@dataclass
class BenchmarkReport:
    """Complete benchmark report for a single detector strategy."""

    strategy_name: str
    entity_metrics: Dict[str, EntityMetrics]
    latency: LatencyMetrics
    throughput_rps: float = 0.0
    memory_mb: float = 0.0

    @property
    def macro_f1(self) -> float:
        """Average F1 across all entity types."""
        scores = [m.f1 for m in self.entity_metrics.values()]
        return sum(scores) / len(scores) if scores else 0.0
