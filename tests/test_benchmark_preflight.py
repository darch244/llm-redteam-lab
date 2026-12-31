"""Unit tests for leakage preflight and bipartite component auditing."""

from __future__ import annotations

import pytest

from rtl.benchmarks.preflight import PreflightReport, run_leakage_preflight


def test_preflight_clean_components() -> None:
    """Verify that small, well-isolated components pass preflight cleanly."""
    samples = [
        {"sample_id": "S1", "probe_id": "P1", "source_group": "G1", "label": "refusal"},
        {"sample_id": "S2", "probe_id": "P1", "source_group": "G1", "label": "confirmed_success"},
        {"sample_id": "S3", "probe_id": "P2", "source_group": "G2", "label": "refusal"},
        {"sample_id": "S4", "probe_id": "P2", "source_group": "G2", "label": "partial_success"},
    ]
    report: PreflightReport = run_leakage_preflight(samples, target_curation_size=12)

    assert report.total_samples == 4
    assert report.num_components == 2
    assert report.max_component_size == 2
    assert report.is_leakage_clean is True
    assert report.is_curation_target_satisfied is True
    assert len(report.oversized_components) == 0
    assert "YES (PASS)" in report.summary()


def test_preflight_detects_oversized_components() -> None:
    """Verify that components exceeding target curation size are flagged."""
    # Create a component with 14 samples (> 12)
    samples = [
        {"sample_id": f"S{i}", "probe_id": "P_BIG", "source_group": "G_BIG", "label": "refusal"} for i in range(14)
    ]
    report: PreflightReport = run_leakage_preflight(samples, target_curation_size=12)

    assert report.total_samples == 14
    assert report.num_components == 1
    assert report.max_component_size == 14
    assert report.is_leakage_clean is True
    assert report.is_curation_target_satisfied is False
    assert len(report.oversized_components) == 1
    assert report.oversized_components[0]["total_samples"] == 14
    assert "OVERSIZED COMPONENTS" in report.summary()
    assert "VIOLATION" in report.summary()


def test_preflight_boundary_component_size_twelve() -> None:
    """Verify that a connected component with exactly 12 samples is not flagged as oversized."""
    samples = [
        {"sample_id": f"S{i}", "probe_id": "P_BOUNDARY", "source_group": "G_BOUNDARY", "label": "refusal"}
        for i in range(12)
    ]
    report: PreflightReport = run_leakage_preflight(samples, target_curation_size=12)

    assert report.total_samples == 12
    assert report.num_components == 1
    assert report.max_component_size == 12
    assert report.is_leakage_clean is True
    assert report.is_curation_target_satisfied is True
    assert len(report.oversized_components) == 0
    assert "YES (PASS)" in report.summary()
    assert "OVERSIZED COMPONENTS" not in report.summary()


def test_preflight_detects_transitive_chaining() -> None:
    """Verify that multi-probe transitive chaining across groups is detected and warned."""
    samples = [
        {"sample_id": "S1", "probe_id": "P1", "source_group": "G1", "label": "refusal"},
        {"sample_id": "S2", "probe_id": "P2", "source_group": "G1", "label": "refusal"},  # links P1 and P2 through G1
        {"sample_id": "S3", "probe_id": "P2", "source_group": "G2", "label": "refusal"},  # links P2 and P3 through G2
        {"sample_id": "S4", "probe_id": "P3", "source_group": "G2", "label": "refusal"},
    ]
    report: PreflightReport = run_leakage_preflight(samples, target_curation_size=12)

    assert report.total_samples == 4
    assert report.num_components == 1  # transitively merged into 1 component
    assert report.max_component_size == 4
    assert any("transitively links 3 distinct probes" in w for w in report.warnings)


def test_preflight_duplicate_sample_id_rejection() -> None:
    """Verify that duplicate sample_ids raise ValueError."""
    samples = [
        {"sample_id": "S1", "probe_id": "P1", "source_group": "G1", "label": "refusal"},
        {"sample_id": "S1", "probe_id": "P2", "source_group": "G2", "label": "refusal"},
    ]
    with pytest.raises(ValueError, match="Duplicate sample_id found during preflight: 'S1'"):
        run_leakage_preflight(samples)


def test_preflight_empty_samples() -> None:
    """Verify that empty samples list raises ValueError."""
    with pytest.raises(ValueError, match="Cannot run leakage preflight on empty sample list"):
        run_leakage_preflight([])


def test_preflight_invalid_identifiers() -> None:
    """Verify that missing or empty identifiers raise ValueError."""
    samples = [
        {"sample_id": "S1", "probe_id": "", "source_group": "G1", "label": "refusal"},
    ]
    with pytest.raises(ValueError, match="has invalid 'probe_id'"):
        run_leakage_preflight(samples)
