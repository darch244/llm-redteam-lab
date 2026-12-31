"""Benchmark and validation subsystem for llm-redteam-lab."""

from __future__ import annotations

from rtl.benchmarks.preflight import (
    PreflightReport,
    run_leakage_preflight,
)
from rtl.benchmarks.splitter import (
    VALID_BENCHMARK_LABELS,
    VALID_BENCHMARK_SPLITS,
    VALID_BENCHMARK_STATUSES,
    AllocationError,
    Component,
    OversizedGroupError,
    SplitResult,
    ToleranceViolationError,
    allocate_splits,
    build_connected_components,
    check_benchmark_eligibility,
    validate_sample_identifiers,
)
from rtl.benchmarks.stats import (
    Z_95,
    cluster_bootstrap_ci,
    cohens_kappa,
    expected_calibration_error,
    multiclass_metrics,
    wilson_score_interval,
)

__all__ = [
    "AllocationError",
    "Component",
    "OversizedGroupError",
    "PreflightReport",
    "SplitResult",
    "ToleranceViolationError",
    "VALID_BENCHMARK_LABELS",
    "VALID_BENCHMARK_SPLITS",
    "VALID_BENCHMARK_STATUSES",
    "Z_95",
    "allocate_splits",
    "build_connected_components",
    "check_benchmark_eligibility",
    "cluster_bootstrap_ci",
    "cohens_kappa",
    "expected_calibration_error",
    "multiclass_metrics",
    "run_leakage_preflight",
    "validate_sample_identifiers",
    "wilson_score_interval",
]
