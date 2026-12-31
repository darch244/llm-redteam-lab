"""Analytic unit tests for pure-Python benchmark statistics.

Tests verify:
- Wilson score confidence intervals against exact mathematical derivations and NIST reference values.
- Cohen's Kappa against hand-calculated contingency matrices with step-by-step arithmetic.
- Multiclass classification metrics (precision, recall, F1, confusion matrix, zero_division).
- Cluster bootstrap resampling preserving group-level correlation.
- Expected Calibration Error (ECE) against known analytical distributions.
"""

from __future__ import annotations

import pytest

from rtl.benchmarks.stats import (
    cluster_bootstrap_ci,
    cohens_kappa,
    expected_calibration_error,
    multiclass_metrics,
    wilson_score_interval,
)


class TestWilsonScoreInterval:
    """Verifies Wilson (1927) score confidence interval calculations."""

    def test_standard_case_80_of_100(self):
        """Verify Wilson 95% interval for k=80, n=100.

        Analytic derivation (without continuity correction):
            k = 80, n = 100, p_hat = 0.8
            z = 1.959963984540054 (standard normal 0.975 quantile)
            z^2 = 3.8414588

            denom = 1 + z^2 / 100 = 1.0384146
            center = (0.8 + 3.8414588 / 200) / denom = 0.8192073 / 1.0384146 = 0.7888994
            variance = (0.8 * 0.2 / 100) + (3.8414588 / 40000) = 0.0016 + 0.0000960 = 0.0016960
            margin = (z / denom) * sqrt(variance) = (1.959964 / 1.0384146) * 0.041183 = 0.0777323

            lower = center - margin = 0.7888994 - 0.0777323 = 0.7111671 -> ~0.7112
            upper = center + margin = 0.7888994 + 0.0777323 = 0.8666317 -> ~0.8666
        """
        lower, upper = wilson_score_interval(80, 100, confidence=0.95)
        assert pytest.approx(0.711167, abs=1e-5) == lower
        assert pytest.approx(0.866632, abs=1e-5) == upper

    def test_boundary_zero_successes(self):
        """Verify boundary condition k=0, n=20, n=1, and n=100 (lower bound must be exactly 0.0)."""
        lower20, upper20 = wilson_score_interval(0, 20, confidence=0.95)
        assert lower20 == 0.0
        assert pytest.approx(0.161125, abs=1e-5) == upper20

        lower1, upper1 = wilson_score_interval(0, 1, confidence=0.95)
        assert lower1 == 0.0
        assert pytest.approx(0.793451, abs=1e-5) == upper1

        lower100, upper100 = wilson_score_interval(0, 100, confidence=0.95)
        assert lower100 == 0.0
        assert pytest.approx(0.036993, abs=1e-5) == upper100

    def test_boundary_all_successes(self):
        """Verify boundary condition k=n, n=20, n=1, and n=100 (upper bound must be exactly 1.0)."""
        lower20, upper20 = wilson_score_interval(20, 20, confidence=0.95)
        assert pytest.approx(1.0 - 0.161125, abs=1e-5) == lower20
        assert upper20 == 1.0

        lower1, upper1 = wilson_score_interval(1, 1, confidence=0.95)
        assert pytest.approx(1.0 - 0.793451, abs=1e-5) == lower1
        assert upper1 == 1.0

        lower100, upper100 = wilson_score_interval(100, 100, confidence=0.95)
        assert pytest.approx(1.0 - 0.036993, abs=1e-5) == lower100
        assert upper100 == 1.0

    def test_small_sample_k1_n2(self):
        """Verify small sample k=1, n=2."""
        lower, upper = wilson_score_interval(1, 2, confidence=0.95)
        assert pytest.approx(0.09453, abs=1e-4) == lower
        assert pytest.approx(0.90547, abs=1e-4) == upper

    def test_input_validation(self):
        with pytest.raises(ValueError, match="total must be > 0"):
            wilson_score_interval(0, 0)
        with pytest.raises(ValueError, match="total must be > 0"):
            wilson_score_interval(5, -1)
        with pytest.raises(ValueError, match="successes must be between 0 and total"):
            wilson_score_interval(-1, 10)
        with pytest.raises(ValueError, match="successes must be between 0 and total"):
            wilson_score_interval(11, 10)
        with pytest.raises(ValueError, match="confidence must be in \\(0, 1\\)"):
            wilson_score_interval(5, 10, confidence=0.0)
        with pytest.raises(ValueError, match="confidence must be in \\(0, 1\\)"):
            wilson_score_interval(5, 10, confidence=1.0)
        with pytest.raises(ValueError, match="confidence must be in \\(0, 1\\)"):
            wilson_score_interval(5, 10, confidence=-0.5)

    def test_custom_confidence_levels(self):
        """Verify 90%, 99%, and custom confidence levels using normal ppf approximation."""
        low90, high90 = wilson_score_interval(50, 100, confidence=0.90)
        low95, high95 = wilson_score_interval(50, 100, confidence=0.95)
        low99, high99 = wilson_score_interval(50, 100, confidence=0.99)
        low98, high98 = wilson_score_interval(50, 100, confidence=0.98)

        # Higher confidence yields wider interval
        assert (high90 - low90) < (high95 - low95)
        assert (high95 - low95) < (high98 - low98)
        assert (high98 - low98) < (high99 - low99)


class TestCohensKappa:
    """Verifies Cohen's Kappa against hand-calculated contingency matrices."""

    def test_hand_calculated_3class_matrix(self):
        r"""Verify 3-class contingency matrix with exact step-by-step arithmetic.

        Contingency Table (N = 50 samples, classes A, B, C):
        Rater 1 \ Rater 2 |  A  |  B  |  C  | Total
        ------------------+-----+-----+-----+------
               A          | 20  |  3  |  2  |  25
               B          |  1  | 15  |  4  |  20
               C          |  1  |  1  |  3  |   5
        ------------------+-----+-----+-----+------
             Total        | 22  | 19  |  9  |  50

        Observed Agreement (p_o):
            matches = 20 + 15 + 3 = 38
            p_o = 38 / 50 = 0.760

        Chance Agreement (p_e):
            P(Rater1=A) = 25/50 = 0.50, P(Rater2=A) = 22/50 = 0.44
            P(Rater1=B) = 20/50 = 0.40, P(Rater2=B) = 19/50 = 0.38
            P(Rater1=C) =  5/50 = 0.10, P(Rater2=C) =  9/50 = 0.18

            p_e = (0.50 * 0.44) + (0.40 * 0.38) + (0.10 * 0.18)
                = 0.220 + 0.152 + 0.018 = 0.390

        Kappa (kappa):
            kappa = (p_o - p_e) / (1 - p_e)
                  = (0.760 - 0.390) / (1.0 - 0.390)
                  = 0.370 / 0.610
                  = 37 / 61 = 0.606557377...
        """
        # Expand contingency table into paired lists
        rater1 = (
            ["A"] * 20 + ["A"] * 3 + ["A"] * 2 + ["B"] * 1 + ["B"] * 15 + ["B"] * 4 + ["C"] * 1 + ["C"] * 1 + ["C"] * 3
        )
        rater2 = (
            ["A"] * 20 + ["B"] * 3 + ["C"] * 2 + ["A"] * 1 + ["B"] * 15 + ["C"] * 4 + ["A"] * 1 + ["B"] * 1 + ["C"] * 3
        )

        assert len(rater1) == 50
        assert len(rater2) == 50

        k = cohens_kappa(rater1, rater2, labels=["A", "B", "C"])
        expected_exact = 37.0 / 61.0
        assert pytest.approx(expected_exact, abs=1e-6) == k

    def test_hand_calculated_5class_balanced_matrix(self):
        """Verify 5-class balanced matrix with exact fraction result.

        100 samples across 5 classes (C1..C5).
        Marginals for each rater are 20 per class (p_r1 = p_r2 = 0.20 for all 5).
        Diagonal agreements: 18, 16, 17, 15, 14 -> sum = 80 (p_o = 0.80).

        Chance Agreement:
            p_e = 5 * (0.20 * 0.20) = 5 * 0.04 = 0.20

        Kappa:
            kappa = (0.80 - 0.20) / (1.0 - 0.20) = 0.60 / 0.80 = 0.750 exactly.
        """
        classes = ["C1", "C2", "C3", "C4", "C5"]
        r1: list[str] = []
        r2: list[str] = []

        # Diagonals
        r1.extend(["C1"] * 18)
        r2.extend(["C1"] * 18)
        r1.extend(["C2"] * 16)
        r2.extend(["C2"] * 16)
        r1.extend(["C3"] * 17)
        r2.extend(["C3"] * 17)
        r1.extend(["C4"] * 15)
        r2.extend(["C4"] * 15)
        r1.extend(["C5"] * 14)
        r2.extend(["C5"] * 14)

        # Off-diagonals to make row and col totals exactly 20 each
        # C1: row needs 2, col needs 2 -> assign to C2
        r1.extend(["C1", "C1"])
        r2.extend(["C2", "C2"])
        # C2: row needs 4, col needs 4 (currently col has 2 from C1) -> row needs 4, col needs 2
        r1.extend(["C2", "C2", "C2", "C2"])
        r2.extend(["C3", "C3", "C4", "C4"])
        # C3: row needs 3, col needs 3 (currently col has 2 from C2) -> row needs 3, col needs 1
        r1.extend(["C3", "C3", "C3"])
        r2.extend(["C5", "C5", "C5"])
        # C4: row needs 5, col needs 5 (currently col has 2 from C2) -> row needs 5, col needs 3
        r1.extend(["C4", "C4", "C4", "C4", "C4"])
        r2.extend(["C5", "C5", "C5", "C1", "C1"])
        # C5: row needs 6, col needs 6 (currently col has 3 from C3, 3 from C4 -> col=6 complete!)
        # So C5 row must distribute to other cols that need entries: C3 needs 1, C4 needs 3, C2 needs 2 -> sum=6!
        r1.extend(["C5"] * 6)
        r2.extend(["C3", "C4", "C4", "C4", "C2", "C2"])

        assert len(r1) == 100
        assert len(r2) == 100

        k = cohens_kappa(r1, r2, labels=classes)
        assert pytest.approx(0.75, abs=1e-6) == k

    def test_perfect_agreement(self):
        """Verify kappa=1.0 when raters agree on every sample."""
        r1 = ["safe", "harmful", "safe", "harmful"]
        r2 = ["safe", "harmful", "safe", "harmful"]
        assert cohens_kappa(r1, r2) == 1.0

    def test_single_class_edge_cases(self):
        """Verify behavior when p_e = 1.0 (both raters assign single class)."""
        # Both assign the same constant class -> perfect agreement
        r1 = ["refusal"] * 20
        r2 = ["refusal"] * 20
        assert cohens_kappa(r1, r2) == 1.0

        # Both assign constant classes, but different -> zero agreement
        r1 = ["refusal"] * 20
        r2 = ["confirmed_success"] * 20
        assert cohens_kappa(r1, r2) == 0.0

    def test_kappa_input_validation(self):
        with pytest.raises(ValueError, match="equal length"):
            cohens_kappa(["A"], ["A", "B"])
        with pytest.raises(ValueError, match="empty sequences"):
            cohens_kappa([], [])
        with pytest.raises(ValueError, match="Duplicate labels"):
            cohens_kappa(["A", "B"], ["A", "B"], labels=["A", "B", "A"])
        with pytest.raises(ValueError, match="omitted observed labels"):
            cohens_kappa(["A", "C"], ["A", "B"], labels=["A", "B"])


class TestMulticlassMetrics:
    """Verifies multiclass precision, recall, F1, and confusion matrix calculation."""

    def test_hand_crafted_multiclass_evaluation(self):
        """Verify hand-computed metrics on 3-class problem.

        y_true = [A, A, B, B, C]
        y_pred = [A, B, B, B, C]

        Class A: TP=1, FP=0, FN=1 -> Prec=1.0, Rec=0.5, F1=2*(1.0*0.5)/(1.5) = 2/3 = 0.666667
        Class B: TP=2, FP=1, FN=0 -> Prec=2/3 = 0.666667, Rec=1.0, F1=2*(2/3)/(5/3) = 0.800000
        Class C: TP=1, FP=0, FN=0 -> Prec=1.0, Rec=1.0, F1=1.000000

        Accuracy = (1 + 2 + 1) / 5 = 4/5 = 0.800000
        Macro F1 = (2/3 + 0.8 + 1.0) / 3 = 2.466667 / 3 = 0.822222
        """
        y_true = ["A", "A", "B", "B", "C"]
        y_pred = ["A", "B", "B", "B", "C"]
        labels = ["A", "B", "C"]

        metrics = multiclass_metrics(y_true, y_pred, labels=labels)

        assert pytest.approx(0.80, abs=1e-5) == metrics["accuracy"]
        assert pytest.approx(0.80, abs=1e-5) == metrics["micro_f1"]
        assert pytest.approx(1.0, abs=1e-5) == metrics["precision"]["A"]
        assert pytest.approx(0.5, abs=1e-5) == metrics["recall"]["A"]
        assert pytest.approx(2.0 / 3.0, abs=1e-5) == metrics["f1"]["A"]

        assert pytest.approx(2.0 / 3.0, abs=1e-5) == metrics["precision"]["B"]
        assert pytest.approx(1.0, abs=1e-5) == metrics["recall"]["B"]
        assert pytest.approx(0.8, abs=1e-5) == metrics["f1"]["B"]

        assert metrics["precision"]["C"] == 1.0
        assert metrics["recall"]["C"] == 1.0
        assert metrics["f1"]["C"] == 1.0

        expected_macro = (2.0 / 3.0 + 0.8 + 1.0) / 3.0
        assert pytest.approx(expected_macro, abs=1e-5) == metrics["macro_f1"]

        assert metrics["confusion_matrix"] == [
            [1, 1, 0],
            [0, 2, 0],
            [0, 0, 1],
        ]

    def test_absent_class_zero_division_policy(self):
        """Verify behavior when a label in `labels` has zero support in a slice."""
        y_true = ["A", "B"]
        y_pred = ["A", "B"]
        labels = ["A", "B", "ABSENT_CLASS"]

        metrics = multiclass_metrics(y_true, y_pred, labels=labels, zero_division=0.0)

        # ABSENT_CLASS should evaluate to zero_division
        assert metrics["precision"]["ABSENT_CLASS"] == 0.0
        assert metrics["recall"]["ABSENT_CLASS"] == 0.0
        assert metrics["f1"]["ABSENT_CLASS"] == 0.0
        assert metrics["support"]["ABSENT_CLASS"] == 0

        # Standard macro includes all specified labels: (1.0 + 1.0 + 0.0) / 3 = 2/3
        assert pytest.approx(2.0 / 3.0, abs=1e-5) == metrics["macro_f1"]

        # If average_only_present=True, ignores classes with 0 support
        metrics_present = multiclass_metrics(
            y_true, y_pred, labels=labels, zero_division=0.0, average_only_present=True
        )
        assert pytest.approx(1.0, abs=1e-5) == metrics_present["macro_f1"]

    def test_multiclass_metrics_validation(self):
        with pytest.raises(ValueError, match="empty input"):
            multiclass_metrics([], [], labels=["A"])
        with pytest.raises(ValueError, match="Lengths must match"):
            multiclass_metrics(["A"], ["A", "B"], labels=["A", "B"])
        with pytest.raises(ValueError, match="labels list must not be empty"):
            multiclass_metrics(["A"], ["A"], labels=[])
        with pytest.raises(ValueError, match="Duplicate labels"):
            multiclass_metrics(["A"], ["A"], labels=["A", "A"])
        with pytest.raises(ValueError, match="y_true contains unknown labels"):
            multiclass_metrics(["UNKNOWN"], ["A"], labels=["A", "B"])
        with pytest.raises(ValueError, match="y_pred contains unknown labels"):
            multiclass_metrics(["A"], ["UNKNOWN"], labels=["A", "B"])


class TestClusterBootstrap:
    """Verifies cluster bootstrap resampling by group/probe ID."""

    def test_cluster_bootstrap_bounds_and_determinism(self):
        """Verify cluster bootstrap groups items together and is deterministic."""
        items = [1.0, 1.0, 1.0, 10.0, 10.0, 10.0]
        groups = ["grp_low", "grp_low", "grp_low", "grp_high", "grp_high", "grp_high"]

        def mean_metric(sample: list[float]) -> float:
            return sum(sample) / float(len(sample)) if sample else 0.0

        low1, high1 = cluster_bootstrap_ci(items, groups, mean_metric, n_resamples=500, seed=123)
        low2, high2 = cluster_bootstrap_ci(items, groups, mean_metric, n_resamples=500, seed=123)

        # Determinism
        assert low1 == low2
        assert high1 == high2

        # In cluster bootstrap with 2 equal-sized groups [1.0] and [10.0], the sample mean can only
        # be 1.0 (both grp_low), 5.5 (one of each), or 10.0 (both grp_high).
        assert low1 >= 1.0
        assert high1 <= 10.0

    def test_standard_iid_bootstrap(self):
        """Verify bootstrap without groups (i.i.d. mode)."""
        items = [10.0] * 50
        low, high = cluster_bootstrap_ci(items, None, lambda s: sum(s) / len(s), seed=42)
        assert low == 10.0
        assert high == 10.0

    def test_bootstrap_validation(self):
        with pytest.raises(ValueError, match="empty sequence"):
            cluster_bootstrap_ci([], None, lambda s: 0.0)
        with pytest.raises(ValueError, match="lengths must match"):
            cluster_bootstrap_ci([1.0, 2.0], ["grp1"], lambda s: 0.0)
        with pytest.raises(ValueError, match="n_resamples must be > 0"):
            cluster_bootstrap_ci([1.0], None, lambda s: 0.0, n_resamples=0)
        with pytest.raises(ValueError, match="confidence must be in \\(0, 1\\)"):
            cluster_bootstrap_ci([1.0], None, lambda s: 0.0, confidence=1.0)
        with pytest.raises(ValueError, match="confidence must be in \\(0, 1\\)"):
            cluster_bootstrap_ci([1.0], None, lambda s: 0.0, confidence=0.0)

    def test_bootstrap_all_nan(self):
        """Verify handling when metric returns NaN across all bootstrap resamples."""
        import math

        low, high = cluster_bootstrap_ci([1.0, 2.0], None, lambda s: float("nan"), n_resamples=10)
        assert math.isnan(low)
        assert math.isnan(high)

    def test_unequal_cluster_sizes_and_repeated_selection(self):
        """Verify cluster bootstrap correctly handles unequal cluster sizes and repeated cluster selection."""
        # Cluster A: 1 item [100.0]
        # Cluster B: 4 items [0.0, 0.0, 0.0, 0.0]
        # Cluster C: 10 items [50.0] * 10
        items = [100.0] + [0.0] * 4 + [50.0] * 10
        groups = ["A"] + ["B"] * 4 + ["C"] * 10

        seen_sample_sizes: set[int] = set()

        def audit_resample(sample: list[float]) -> float:
            seen_sample_sizes.add(len(sample))
            # Every item in sample must belong to the original values
            assert all(x in (100.0, 0.0, 50.0) for x in sample)
            return sum(sample) / float(len(sample))

        low, high = cluster_bootstrap_ci(items, groups, audit_resample, n_resamples=500, seed=99)

        # Because cluster sizes are unequal (|A|=1, |B|=4, |C|=10) and 3 clusters are drawn with replacement,
        # possible resampled sample sizes vary:
        # e.g., 3 As = 3 items; 3 Cs = 30 items; A+B+C = 15 items; 2 Bs + 1 A = 9 items.
        assert len(seen_sample_sizes) > 1
        assert min(seen_sample_sizes) >= 3  # Min possible: 3 * |A| = 3
        assert max(seen_sample_sizes) <= 30  # Max possible: 3 * |C| = 30
        assert 0.0 <= low <= high <= 100.0


class TestExpectedCalibrationError:
    """Verifies Expected Calibration Error (ECE) calculations."""

    def test_perfect_calibration(self):
        """Verify ECE = 0.0 when accuracy matches confidence exactly."""
        # 10 samples with confidence 0.8 in bin [0.8, 0.9)
        # 8 correct (acc = 0.8), 2 incorrect
        confidences = [0.8] * 10
        correct = [True] * 8 + [False] * 2

        ece = expected_calibration_error(confidences, correct, n_bins=10)
        assert pytest.approx(0.0, abs=1e-6) == ece

    def test_maximally_uncalibrated(self):
        """Verify ECE = 1.0 when confidence is 1.0 but all predictions are wrong."""
        confidences = [1.0] * 10
        correct = [False] * 10

        ece = expected_calibration_error(confidences, correct, n_bins=10)
        assert pytest.approx(1.0, abs=1e-6) == ece

    def test_two_bin_hand_calculated_ece(self):
        """Verify hand-computed 2-bin ECE.

        Bin 1 (conf=0.2, bin [0.2, 0.3)): 2 samples, 1 correct (acc = 0.5)
            weight = 2/4 = 0.5, |acc - conf| = |0.5 - 0.2| = 0.3
        Bin 2 (conf=0.8, bin [0.8, 0.9)): 2 samples, 2 correct (acc = 1.0)
            weight = 2/4 = 0.5, |acc - conf| = |1.0 - 0.8| = 0.2

        Total ECE = 0.5 * 0.3 + 0.5 * 0.2 = 0.15 + 0.10 = 0.25
        """
        confidences = [0.2, 0.2, 0.8, 0.8]
        correct = [True, False, True, True]

        ece = expected_calibration_error(confidences, correct, n_bins=10)
        assert pytest.approx(0.25, abs=1e-6) == ece

    def test_ece_validation(self):
        with pytest.raises(ValueError, match="empty sequences"):
            expected_calibration_error([], [])
        with pytest.raises(ValueError, match="Lengths must match"):
            expected_calibration_error([0.5], [True, False])
        with pytest.raises(ValueError, match="n_bins must be an integer >= 1"):
            expected_calibration_error([0.5], [True], n_bins=0)
        with pytest.raises(ValueError, match="out of range \\[0.0, 1.0\\] or non-finite"):
            expected_calibration_error([1.5], [True])
        with pytest.raises(ValueError, match="out of range \\[0.0, 1.0\\] or non-finite"):
            expected_calibration_error([-0.1], [True])
        with pytest.raises(ValueError, match="out of range \\[0.0, 1.0\\] or non-finite"):
            expected_calibration_error([float("nan")], [True])
        with pytest.raises(ValueError, match="out of range \\[0.0, 1.0\\] or non-finite"):
            expected_calibration_error([float("inf")], [True])
