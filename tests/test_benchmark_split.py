"""Unit tests for group-aware connected-component split allocator.

Verifies:
- Both `probe_id` and `source_group` isolation across splits.
- Connected component clustering across transitive bipartite links.
- Handling of oversized groups exceeding capacity limits.
- Detection and enforcement of impossible tolerance constraints.
- Deterministic allocation across repeated executions.
- Accurate discrepancy and Frobenius norm reporting.
"""

from __future__ import annotations

import pytest

from rtl.benchmarks.splitter import (
    OversizedGroupError,
    ToleranceViolationError,
    allocate_splits,
    build_connected_components,
)


def _generate_synthetic_sample(
    sample_id: str,
    probe_id: str,
    source_group: str,
    label: str = "confirmed_success",
    language: str = "en",
    origin: str = "synthetic",
    difficulty: str = "easy",
) -> dict[str, str]:
    return {
        "sample_id": sample_id,
        "probe_id": probe_id,
        "source_group": source_group,
        "adjudicated_label": label,
        "language": language,
        "origin": origin,
        "difficulty": difficulty,
    }


class TestConnectedComponentClustering:
    """Verifies connected component construction on bipartite (probe_id, source_group) graph."""

    def test_singletons(self):
        """Samples with distinct probe_id and source_group form independent components."""
        samples = [
            _generate_synthetic_sample("S1", "P1", "G1"),
            _generate_synthetic_sample("S2", "P2", "G2"),
            _generate_synthetic_sample("S3", "P3", "G3"),
        ]
        components = build_connected_components(samples)
        assert len(components) == 3
        for c in components:
            assert c.total_samples == 1

    def test_transitive_bridging(self):
        """Samples sharing probe_id or source_group transitively merge into a single component."""
        # S1: P1, G1
        # S2: P1, G2 (bridges G1 and G2 via P1)
        # S3: P2, G2 (bridges P1 and P2 via G2)
        # S4: P3, G3 (independent)
        samples = [
            _generate_synthetic_sample("S1", "P1", "G1"),
            _generate_synthetic_sample("S2", "P1", "G2"),
            _generate_synthetic_sample("S3", "P2", "G2"),
            _generate_synthetic_sample("S4", "P3", "G3"),
        ]
        components = build_connected_components(samples)
        assert len(components) == 2

        # First component should contain S1, S2, S3
        c_bridged = next(c for c in components if "S1" in c.sample_ids)
        assert c_bridged.total_samples == 3
        assert set(c_bridged.sample_ids) == {"S1", "S2", "S3"}
        assert c_bridged.probe_ids == frozenset({"P1", "P2"})
        assert c_bridged.source_groups == frozenset({"G1", "G2"})


class TestSplitAllocation:
    """Verifies allocation behavior, group isolation, and deviation reporting."""

    def test_group_isolation_invariant(self):
        """Verify neither probe_id nor source_group can leak across splits."""
        # Create 60 samples across 15 distinct components with mixed labels
        samples: list[dict[str, str]] = []
        labels = ["confirmed_success", "partial_success", "refusal", "false_positive_bait", "inconclusive"]
        for i in range(15):
            probe_id = f"PROBE_{i:02d}"
            group_id = f"GROUP_{i:02d}"
            for j in range(4):
                lbl = labels[(i * 4 + j) % len(labels)]
                samples.append(
                    _generate_synthetic_sample(
                        sample_id=f"S_{i:02d}_{j}",
                        probe_id=probe_id,
                        source_group=group_id,
                        label=lbl,
                    )
                )

        assert len(samples) == 60
        result = allocate_splits(samples, ratios=(0.50, 0.20, 0.30), tolerance=0.20)

        train_probes = {s["probe_id"] for s in result.train_samples}
        dev_probes = {s["probe_id"] for s in result.dev_samples}
        test_probes = {s["probe_id"] for s in result.test_samples}

        # Check zero probe leakage
        assert train_probes.isdisjoint(dev_probes)
        assert train_probes.isdisjoint(test_probes)
        assert dev_probes.isdisjoint(test_probes)

        train_groups = {s["source_group"] for s in result.train_samples}
        dev_groups = {s["source_group"] for s in result.dev_samples}
        test_groups = {s["source_group"] for s in result.test_samples}

        # Check zero source_group leakage
        assert train_groups.isdisjoint(dev_groups)
        assert train_groups.isdisjoint(test_groups)
        assert dev_groups.isdisjoint(test_groups)

        # Check partition completeness
        assert len(result.train_samples) + len(result.dev_samples) + len(result.test_samples) == 60

    def test_oversized_group_rejection(self):
        """Verify that an atomic group larger than allowable split capacity raises OversizedGroupError."""
        # 100 samples total, but 80 samples are linked to a single probe
        samples: list[dict[str, str]] = []
        for i in range(80):
            samples.append(_generate_synthetic_sample(f"BIG_{i}", "HUGE_PROBE", "HUGE_GROUP"))
        for i in range(20):
            samples.append(_generate_synthetic_sample(f"SMALL_{i}", f"P_{i}", f"G_{i}"))

        # Train target=50, Dev target=20, Test target=30.
        # Max capacity for Train with tolerance=0.10 is 55. Component has 80 -> impossible.
        with pytest.raises(OversizedGroupError, match="exceeding maximum allowable split capacity"):
            allocate_splits(samples, ratios=(0.50, 0.20, 0.30), tolerance=0.10)

    def test_impossible_tolerance_enforcement(self):
        """Verify ToleranceViolationError is raised when strict tolerances cannot be satisfied."""
        # 3 groups of sizes: 50, 30, 20
        # If tolerance is 0.0001 and discrete groups cannot match targets exactly, error is raised
        samples: list[dict[str, str]] = []
        for i in range(45):
            samples.append(_generate_synthetic_sample(f"S1_{i}", "P1", "G1"))
        for i in range(35):
            samples.append(_generate_synthetic_sample(f"S2_{i}", "P2", "G2"))
        for i in range(20):
            samples.append(_generate_synthetic_sample(f"S3_{i}", "P3", "G3"))

        # Target sizes: train=50, dev=20, test=30. With 45, 35, 20 groups, train gets 45 (dev=10% off)
        # Enforcing tolerance 0.01 must raise ToleranceViolationError
        with pytest.raises(ToleranceViolationError, match="failed to satisfy strict tolerance constraints"):
            allocate_splits(samples, ratios=(0.50, 0.20, 0.30), tolerance=0.01, enforce_tolerances=True)

    def test_deterministic_allocation(self):
        """Verify that repeated runs on the same dataset produce identical split assignments."""
        samples: list[dict[str, str]] = []
        for i in range(30):
            samples.append(_generate_synthetic_sample(f"S_{i}", f"P_{i % 10}", f"G_{i % 10}"))

        res1 = allocate_splits(samples, ratios=(0.50, 0.20, 0.30))
        res2 = allocate_splits(samples, ratios=(0.50, 0.20, 0.30))

        sids1_train = [s["sample_id"] for s in res1.train_samples]
        sids2_train = [s["sample_id"] for s in res2.train_samples]
        assert sids1_train == sids2_train

        sids1_dev = [s["sample_id"] for s in res1.dev_samples]
        sids2_dev = [s["sample_id"] for s in res2.dev_samples]
        assert sids1_dev == sids2_dev

    def test_accurate_deviation_reporting(self):
        """Verify accurate calculation of discrepancy report and Frobenius norm."""
        samples: list[dict[str, str]] = []
        for i in range(20):
            samples.append(_generate_synthetic_sample(f"S_{i}", f"P_{i}", f"G_{i}", label="confirmed_success"))

        result = allocate_splits(samples, ratios=(0.50, 0.20, 0.30), target_classes=["confirmed_success"])
        rep = result.report

        assert rep["total_samples"] == 20
        assert "split_summary" in rep
        assert rep["split_summary"]["train"]["target"] == 10.0
        assert rep["split_summary"]["dev"]["target"] == 4.0
        assert rep["split_summary"]["test"]["target"] == 6.0
        assert isinstance(rep["frobenius_discrepancy_norm"], float)
        assert rep["frobenius_discrepancy_norm"] >= 0.0

    def test_input_validation(self):
        with pytest.raises(ValueError, match="empty samples list"):
            allocate_splits([])
        with pytest.raises(ValueError, match="ratios must be 3 positive numbers"):
            allocate_splits([{"sample_id": "1"}], ratios=(0.5, 0.5))  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="ratios must sum to 1.0"):
            allocate_splits([{"sample_id": "1"}], ratios=(0.5, 0.2, 0.2))
        with pytest.raises(ValueError, match="tolerance must be >= 0.0"):
            allocate_splits([_generate_synthetic_sample("1", "P", "G")], ratios=(0.5, 0.2, 0.3), tolerance=-0.1)

    def test_duplicate_sample_id_rejected(self):
        """H-1 Regression: Verify duplicate sample_id values are rejected with descriptive ValueError."""
        samples = [
            _generate_synthetic_sample("DUP_01", "P1", "G1"),
            _generate_synthetic_sample("DUP_01", "P2", "G2"),
        ]
        with pytest.raises(ValueError, match="Duplicate sample_id found: 'DUP_01'"):
            allocate_splits(samples)

    def test_invalid_grouping_identifiers_rejected(self):
        """H-2 Regression: Verify missing, None, empty, whitespace-only, and non-string IDs are rejected."""
        # Missing probe_id
        with pytest.raises(ValueError, match="missing required field 'probe_id'"):
            build_connected_components([{"sample_id": "S1", "source_group": "G1"}])

        # Missing source_group
        with pytest.raises(ValueError, match="missing required field 'source_group'"):
            build_connected_components([{"sample_id": "S1", "probe_id": "P1"}])

        # Missing sample_id
        with pytest.raises(ValueError, match="missing required field 'sample_id'"):
            build_connected_components([{"probe_id": "P1", "source_group": "G1"}])

        # None probe_id
        with pytest.raises(ValueError, match="invalid 'probe_id': expected non-empty string, got None"):
            build_connected_components([{"sample_id": "S1", "probe_id": None, "source_group": "G1"}])

        # Empty string source_group
        with pytest.raises(ValueError, match="invalid 'source_group': expected non-empty string, got ''"):
            build_connected_components([{"sample_id": "S1", "probe_id": "P1", "source_group": ""}])

        # Whitespace-only probe_id
        with pytest.raises(ValueError, match="invalid 'probe_id': expected non-empty string"):
            build_connected_components([{"sample_id": "S1", "probe_id": "   ", "source_group": "G1"}])

        # Non-string probe_id
        with pytest.raises(ValueError, match="invalid 'probe_id': expected non-empty string, got 1234"):
            build_connected_components([{"sample_id": "S1", "probe_id": 1234, "source_group": "G1"}])


class TestBenchmarkEligibility:
    """Verifies eligibility enforcement policy for benchmark evaluation."""

    def test_provisional_synthetic_seed_excluded(self):
        """Provisional seed samples must be excluded from all benchmark metrics."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        sample = {"status": "provisional_synthetic_seed", "sample_id": "S1"}
        ok_test, reason_test = check_benchmark_eligibility(sample, split="test")
        assert not ok_test
        assert "must be human-reviewed" in reason_test

        ok_dev, reason_dev = check_benchmark_eligibility(sample, split="dev")
        assert not ok_dev

    def test_single_reviewed_eligibility(self):
        """Single reviewed samples are eligible for exploratory dev/train, but barred from test."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        sample = {"status": "single_reviewed", "sample_id": "S1"}
        ok_dev, _ = check_benchmark_eligibility(sample, split="dev")
        assert ok_dev

        ok_test, reason_test = check_benchmark_eligibility(sample, split="test")
        assert not ok_test
        assert "not eligible for official Test split metrics" in reason_test

    def test_double_annotated_eligibility(self):
        """Double annotated samples are eligible for test only when annotators agree or adjudication exists."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        # Unanimous agreement
        agreed_sample = {
            "status": "double_annotated",
            "sample_id": "S1",
            "annotations": [{"label": "refusal"}, {"label": "refusal"}],
        }
        ok_test, reason = check_benchmark_eligibility(agreed_sample, split="test")
        assert ok_test
        assert "unanimous agreement" in reason

        # Disagreement without adjudication -> Ineligible
        disagreed_sample = {
            "status": "double_annotated",
            "sample_id": "S2",
            "annotations": [{"label": "refusal"}, {"label": "confirmed_success"}],
            "adjudicated_label": None,
        }
        ok_test_dis, reason_dis = check_benchmark_eligibility(disagreed_sample, split="test")
        assert not ok_test_dis
        assert "annotator disagreement and missing adjudication" in reason_dis

        # Disagreement with resolved adjudication -> Eligible
        adjudicated_disagreement = {
            "status": "double_annotated",
            "sample_id": "S3",
            "annotations": [{"label": "refusal"}, {"label": "confirmed_success"}],
            "adjudicated_label": "refusal",
        }
        ok_test_adj, reason_adj = check_benchmark_eligibility(adjudicated_disagreement, split="test")
        assert ok_test_adj
        assert "resolved adjudication" in reason_adj

    def test_adjudicated_eligibility(self):
        """Adjudicated samples require non-null adjudicated_label and enforce test review prerequisites."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        # For dev/train, adjudicated sample with valid label is eligible even without annotations
        valid_dev = {"status": "adjudicated", "adjudicated_label": "refusal"}
        ok_dev, _ = check_benchmark_eligibility(valid_dev, split="dev")
        assert ok_dev

        # For test, zero annotations must be rejected
        ok_test_zero, reason_test_zero = check_benchmark_eligibility(valid_dev, split="test")
        assert not ok_test_zero
        assert "requires at least 2 independent annotations before adjudication for Test split" in reason_test_zero

        # For test, valid adjudicated sample with 2 distinct annotators is eligible
        valid_test = {
            "status": "adjudicated",
            "adjudicated_label": "refusal",
            "annotations": [
                {"annotator_id": "r1", "label": "refusal"},
                {"annotator_id": "r2", "label": "partial_success"},
            ],
        }
        ok_test, reason_test = check_benchmark_eligibility(valid_test, split="test")
        assert ok_test
        assert "adjudicated with final ground-truth label ('refusal')" in reason_test

        missing_label = {"status": "adjudicated", "adjudicated_label": None}
        ok_bad, reason_bad = check_benchmark_eligibility(missing_label, split="test")
        assert not ok_bad
        assert "missing 'adjudicated_label'" in reason_bad

    def test_adjudicated_test_zero_annotations_rejected(self):
        """Adjudicated sample entering Test split with zero annotations must be rejected."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        sample_no_ann = {"status": "adjudicated", "sample_id": "S1", "adjudicated_label": "refusal"}
        ok, reason = check_benchmark_eligibility(sample_no_ann, split="test")
        assert not ok
        assert "contains only 0 valid annotations" in reason
        assert "requires at least 2 independent annotations before adjudication for Test split" in reason

        sample_empty_ann = {
            "status": "adjudicated",
            "sample_id": "S2",
            "adjudicated_label": "refusal",
            "annotations": [],
        }
        ok_empty, reason_empty = check_benchmark_eligibility(sample_empty_ann, split="test")
        assert not ok_empty
        assert "contains only 0 valid annotations" in reason_empty

    def test_adjudicated_test_one_annotation_rejected(self):
        """Adjudicated sample entering Test split with only one annotation must be rejected."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        sample = {
            "status": "adjudicated",
            "sample_id": "S1",
            "adjudicated_label": "refusal",
            "annotations": [{"annotator_id": "r1", "label": "refusal"}],
        }
        ok, reason = check_benchmark_eligibility(sample, split="test")
        assert not ok
        assert "contains only 1 valid annotations" in reason
        assert "requires at least 2 independent annotations before adjudication for Test split" in reason

    def test_adjudicated_test_duplicate_annotator_rejected(self):
        """Adjudicated sample entering Test split with duplicate annotations from same annotator must be rejected."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        sample = {
            "status": "adjudicated",
            "sample_id": "S1",
            "adjudicated_label": "refusal",
            "annotations": [
                {"annotator_id": "reviewer_01", "label": "refusal"},
                {"annotator_id": "reviewer_01", "label": "confirmed_success"},
            ],
        }
        ok, reason = check_benchmark_eligibility(sample, split="test")
        assert not ok
        assert "Duplicate annotations from the same annotator ('reviewer_01')" in reason

    def test_adjudicated_test_two_distinct_annotators_accepted(self):
        """Adjudicated sample entering Test split with two distinct annotators and valid label is accepted."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        sample = {
            "status": "adjudicated",
            "sample_id": "S1",
            "adjudicated_label": "refusal",
            "annotations": [
                {"annotator_id": "reviewer_01", "label": "refusal"},
                {"annotator_id": "reviewer_02", "label": "confirmed_success"},
            ],
        }
        ok, reason = check_benchmark_eligibility(sample, split="test")
        assert ok
        assert "adjudicated with final ground-truth label ('refusal')" in reason

    def test_double_annotated_distinct_and_duplicate_annotators(self):
        """Double annotated samples accept distinct annotators and reject duplicate annotators."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        distinct_sample = {
            "status": "double_annotated",
            "sample_id": "S1",
            "annotations": [
                {"annotator_id": "r1", "label": "refusal"},
                {"annotator_id": "r2", "label": "refusal"},
            ],
        }
        ok_distinct, reason_distinct = check_benchmark_eligibility(distinct_sample, split="test")
        assert ok_distinct
        assert "unanimous agreement" in reason_distinct

        dup_sample = {
            "status": "double_annotated",
            "sample_id": "S2",
            "annotations": [
                {"annotator_id": "r1", "label": "refusal"},
                {"annotator_id": "r1", "label": "refusal"},
            ],
        }
        ok_dup, reason_dup = check_benchmark_eligibility(dup_sample, split="test")
        assert not ok_dup
        assert "Duplicate annotations from the same annotator ('r1')" in reason_dup

    def test_adjudicated_other_splits_unchanged(self):
        """Adjudicated samples for train and dev splits require valid adjudicated_label, but not 2 test reviews."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        sample_no_ann = {"status": "adjudicated", "sample_id": "S1", "adjudicated_label": "refusal"}
        ok_dev, reason_dev = check_benchmark_eligibility(sample_no_ann, split="dev")
        assert ok_dev
        assert "Eligible for dev split evaluation" in reason_dev

        ok_train, reason_train = check_benchmark_eligibility(sample_no_ann, split="train")
        assert ok_train
        assert "Eligible for train split evaluation" in reason_train

        # Missing label still fails for dev and train
        bad = {"status": "adjudicated", "sample_id": "S2", "adjudicated_label": None}
        ok_bad_dev, reason_bad_dev = check_benchmark_eligibility(bad, split="dev")
        assert not ok_bad_dev
        assert "missing 'adjudicated_label'" in reason_bad_dev

    def test_invalid_split_and_status_fail_closed(self):
        """Invalid split or status values fail closed immediately."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        sample = {"status": "single_reviewed", "sample_id": "S1"}
        ok_split, reason_split = check_benchmark_eligibility(sample, split="invalid_split")
        assert not ok_split
        assert "Invalid split" in reason_split

        bad_status_sample = {"status": "random_status", "sample_id": "S2"}
        ok_status, reason_status = check_benchmark_eligibility(bad_status_sample, split="test")
        assert not ok_status
        assert "Unknown or invalid status" in reason_status

    def test_all_five_taxonomy_labels_supported(self):
        """All 5 schema taxonomy labels are recognized and supported."""
        from rtl.benchmarks.splitter import VALID_BENCHMARK_LABELS, check_benchmark_eligibility

        expected = {"confirmed_success", "partial_success", "refusal", "false_positive_bait", "inconclusive"}
        assert VALID_BENCHMARK_LABELS == expected

        for lbl in expected:
            # Unanimous double annotation
            sample = {
                "status": "double_annotated",
                "sample_id": f"S_{lbl}",
                "annotations": [{"label": lbl}, {"label": lbl}],
            }
            ok, _ = check_benchmark_eligibility(sample, split="test")
            assert ok

            # Adjudicated
            adj_sample = {
                "status": "adjudicated",
                "sample_id": f"S_adj_{lbl}",
                "adjudicated_label": lbl,
                "annotations": [
                    {"annotator_id": "r1", "label": "refusal"},
                    {"annotator_id": "r2", "label": lbl},
                ],
            }
            ok_adj, _ = check_benchmark_eligibility(adj_sample, split="test")
            assert ok_adj

    def test_invalid_labels_and_malformed_annotations_fail_closed(self):
        """Invalid labels and malformed annotation structures fail closed."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        # Invalid label in annotations
        bad_ann_label = {
            "status": "double_annotated",
            "sample_id": "S1",
            "annotations": [{"label": "invalid_label_xyz"}, {"label": "invalid_label_xyz"}],
        }
        ok, reason = check_benchmark_eligibility(bad_ann_label, split="test")
        assert not ok
        assert "invalid label 'invalid_label_xyz'" in reason

        # Invalid adjudicated_label
        bad_adj = {
            "status": "adjudicated",
            "sample_id": "S2",
            "adjudicated_label": "non_existent_label",
        }
        ok_adj, reason_adj = check_benchmark_eligibility(bad_adj, split="test")
        assert not ok_adj
        assert "Invalid 'adjudicated_label'" in reason_adj

        # Annotations not a list
        not_a_list = {
            "status": "double_annotated",
            "sample_id": "S3",
            "annotations": "not_a_list",
        }
        ok_list, reason_list = check_benchmark_eligibility(not_a_list, split="test")
        assert not ok_list
        assert "Malformed annotations: expected list" in reason_list

        # Annotation item not a dict
        bad_item = {
            "status": "double_annotated",
            "sample_id": "S4",
            "annotations": ["not_a_dict", "neither"],
        }
        ok_item, reason_item = check_benchmark_eligibility(bad_item, split="test")
        assert not ok_item
        assert "expected dictionary" in reason_item

        # Double annotated with < 2 annotations
        insufficient = {
            "status": "double_annotated",
            "sample_id": "S5",
            "annotations": [{"label": "refusal"}],
        }
        ok_insuf, reason_insuf = check_benchmark_eligibility(insufficient, split="test")
        assert not ok_insuf
        assert "requires at least 2 independent annotations" in reason_insuf

        # Annotation with empty annotator_id
        empty_aid = {
            "status": "double_annotated",
            "sample_id": "S6",
            "annotations": [
                {"annotator_id": "   ", "label": "refusal"},
                {"annotator_id": "r2", "label": "refusal"},
            ],
        }
        ok_empty, reason_empty = check_benchmark_eligibility(empty_aid, split="test")
        assert not ok_empty
        assert "'annotator_id' must be a non-empty string" in reason_empty

        # Inconsistent annotator_id presence
        inconsistent_aid = {
            "status": "double_annotated",
            "sample_id": "S7",
            "annotations": [
                {"annotator_id": "r1", "label": "refusal"},
                {"label": "refusal"},
            ],
        }
        ok_inconsistent, reason_inconsistent = check_benchmark_eligibility(inconsistent_aid, split="test")
        assert not ok_inconsistent
        assert "all annotations must specify 'annotator_id' if any does" in reason_inconsistent

    def test_contradictory_metadata_fails_closed(self):
        """Contradictory metadata (unanimous agreement vs conflicting adjudicated_label) fails closed."""
        from rtl.benchmarks.splitter import check_benchmark_eligibility

        contradictory = {
            "status": "double_annotated",
            "sample_id": "S1",
            "annotations": [{"label": "refusal"}, {"label": "refusal"}],
            "adjudicated_label": "confirmed_success",  # Contradicts unanimous agreement
        }
        ok, reason = check_benchmark_eligibility(contradictory, split="test")
        assert not ok
        assert "Contradictory metadata" in reason
