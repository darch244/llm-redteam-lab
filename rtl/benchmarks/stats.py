"""Statistical methods for LLM security evaluation and judge benchmarking.

Provides pure-Python implementations of:
- Wilson score confidence intervals for binomial proportions.
- Cohen's Kappa for inter-rater agreement (including edge cases).
- Multiclass classification metrics (precision, recall, F1, confusion matrix).
- Cluster bootstrap resampling by probe/source group.
- Expected Calibration Error (ECE) for judge confidence scoring.

All implementations use only Python standard library modules (`math`, `random`,
`collections`) to maintain zero external binary dependencies.
"""

from __future__ import annotations

import math
import random
from collections import defaultdict
from collections.abc import Callable, Sequence
from typing import Any, TypeVar

T = TypeVar("T")

# Critical two-tailed z-value for 95% confidence interval under standard normal.
# phi^-1(1 - 0.05/2) = phi^-1(0.975) = 1.959963984540054
Z_95: float = 1.959963984540054


def wilson_score_interval(
    successes: int,
    total: int,
    confidence: float = 0.95,
) -> tuple[float, float]:
    """Calculate the Wilson score confidence interval for a binomial proportion.

    Computes the exact Wilson (1927) interval without continuity correction.
    Note: Standard R `prop.test` applies Yates' continuity correction by default,
    which yields a wider interval; to match this formula in R, use `correct=FALSE`.

    Formula:
        center = (p_hat + z^2 / (2n)) / (1 + z^2 / n)
        margin = (z / (1 + z^2 / n)) * sqrt(p_hat * (1 - p_hat) / n + z^2 / (4n^2))
        lower = max(0.0, center - margin)
        upper = min(1.0, center + margin)

    Args:
        successes: Number of successful events (k).
        total: Total number of trials (n).
        confidence: Desired confidence level (default 0.95).

    Returns:
        tuple (lower_bound, upper_bound) bounded in [0.0, 1.0].

    Raises:
        ValueError: If total <= 0, successes < 0, or successes > total.
    """
    if total <= 0:
        raise ValueError(f"total must be > 0, got {total}")
    if successes < 0 or successes > total:
        raise ValueError(f"successes must be between 0 and total ({total}), got {successes}")
    if not (0.0 < confidence < 1.0):
        raise ValueError(f"confidence must be in (0, 1), got {confidence}")

    if math.isclose(confidence, 0.95, rel_tol=1e-5):
        z = Z_95
    elif math.isclose(confidence, 0.99, rel_tol=1e-5):
        z = 2.5758293035489004
    elif math.isclose(confidence, 0.90, rel_tol=1e-5):
        z = 1.6448536269514722
    else:
        # Approximate normal quantile via inverse error function approximation
        # for arbitrary confidence levels
        alpha = 1.0 - confidence
        p = 1.0 - alpha / 2.0
        # Rational approximation of normal quantile (Wichura / Beasley-Springer-Moro)
        z = _approx_norm_ppf(p)

    n = float(total)
    k = float(successes)
    p_hat = k / n
    z2 = z * z

    denom = 1.0 + (z2 / n)
    center = (p_hat + (z2 / (2.0 * n))) / denom

    variance_term = (p_hat * (1.0 - p_hat) / n) + (z2 / (4.0 * n * n))
    margin = (z / denom) * math.sqrt(variance_term)

    # Enforce exact mathematical boundary conditions on endpoints
    lower = 0.0 if successes == 0 else max(0.0, center - margin)
    upper = 1.0 if successes == total else min(1.0, center + margin)

    return (lower, upper)


def cohens_kappa(
    rater_a: Sequence[T],
    rater_b: Sequence[T],
    labels: Sequence[T] | None = None,
) -> float:
    """Calculate Cohen's Kappa coefficient of inter-rater agreement.

    Formula:
        kappa = (p_o - p_e) / (1.0 - p_e)
    where p_o is observed proportion of agreement, and p_e is expected chance agreement.

    Edge-case handling for undefined cases:
    - If p_e == 1.0 (both raters assigned 100% of samples to the same single category):
        - If that category is identical for both raters (p_o == 1.0), returns 1.0 (perfect agreement).
        - If raters consistently chose different single categories (p_o == 0.0), returns 0.0.
    - If total sample count is 0, raises ValueError.

    Args:
        rater_a: Sequence of ratings from rater A.
        rater_b: Sequence of ratings from rater B.
        labels: Optional explicit list of categories. If None, inferred from union of inputs.

    Returns:
        Kappa coefficient in range [-1.0, 1.0].
    """
    if len(rater_a) != len(rater_b):
        raise ValueError(f"Rating sequences must be of equal length: {len(rater_a)} != {len(rater_b)}")
    n = len(rater_a)
    if n == 0:
        raise ValueError("Cannot calculate Cohen's Kappa on empty sequences")

    observed_set = set(rater_a) | set(rater_b)
    if labels is None:
        unique_labels = sorted(observed_set, key=str)
    else:
        if len(labels) != len(set(labels)):
            raise ValueError("Duplicate labels found in explicit labels list")
        missing_observed = observed_set - set(labels)
        if missing_observed:
            raise ValueError(f"Explicit labels list omitted observed labels: {sorted(missing_observed, key=str)}")
        unique_labels = list(labels)

    # Build contingency table
    contingency: dict[tuple[T, T], int] = defaultdict(int)
    for a, b in zip(rater_a, rater_b, strict=True):
        contingency[(a, b)] += 1

    # Observed agreement
    observed_matches = sum(contingency.get((label, label), 0) for label in unique_labels)
    p_o = observed_matches / float(n)

    # Marginal totals for each rater
    row_totals: dict[T, int] = defaultdict(int)
    col_totals: dict[T, int] = defaultdict(int)
    for a in rater_a:
        row_totals[a] += 1
    for b in rater_b:
        col_totals[b] += 1

    # Chance agreement
    p_e = sum((row_totals[lbl] / float(n)) * (col_totals[lbl] / float(n)) for lbl in unique_labels)

    # Edge case: chance agreement is 1.0
    if math.isclose(p_e, 1.0, rel_tol=1e-9):
        return 1.0 if math.isclose(p_o, 1.0, rel_tol=1e-9) else 0.0

    return (p_o - p_e) / (1.0 - p_e)


def multiclass_metrics(
    y_true: Sequence[T],
    y_pred: Sequence[T],
    labels: Sequence[T],
    zero_division: float = 0.0,
    average_only_present: bool = False,
) -> dict[str, Any]:
    """Calculate multiclass precision, recall, F1, and confusion matrix.

    Policy for unrepresented classes (support == 0):
    - When a class has support 0 in y_true, its precision, recall, and F1 are
      set to `zero_division` (default 0.0).
    - If `average_only_present=True`, `macro_f1` is computed across only the
      subset of classes that actually appear in `y_true`.
    - If `average_only_present=False` (default, matching standard scikit-learn macro),
      `macro_f1` is the arithmetic mean across all specified `labels`.

    Args:
        y_true: Ground truth labels.
        y_pred: Predicted labels from evaluator.
        labels: Exhaustive list of target labels.
        zero_division: Value to assign when denominator is 0 (default 0.0).
        average_only_present: If True, exclude classes with 0 support from macro_f1.

    Returns:
        Dict with keys:
        - "accuracy": float
        - "precision": dict[label, float]
        - "recall": dict[label, float]
        - "f1": dict[label, float]
        - "support": dict[label, int]
        - "macro_f1": float
        - "micro_f1": float
        - "confusion_matrix": list[list[int]] (rows=true, cols=pred)
    """
    if len(y_true) != len(y_pred):
        raise ValueError(f"Lengths must match: len(y_true)={len(y_true)} != len(y_pred)={len(y_pred)}")
    n = len(y_true)
    if n == 0:
        raise ValueError("Cannot calculate metrics on empty input")

    num_classes = len(labels)
    if num_classes == 0:
        raise ValueError("labels list must not be empty")
    if len(labels) != len(set(labels)):
        raise ValueError("Duplicate labels found in labels list")

    label_to_idx = {lbl: i for i, lbl in enumerate(labels)}
    unknown_true = set(y_true) - set(label_to_idx.keys())
    if unknown_true:
        raise ValueError(f"y_true contains unknown labels not in labels list: {sorted(unknown_true, key=str)}")
    unknown_pred = set(y_pred) - set(label_to_idx.keys())
    if unknown_pred:
        raise ValueError(f"y_pred contains unknown labels not in labels list: {sorted(unknown_pred, key=str)}")

    matrix = [[0] * num_classes for _ in range(num_classes)]

    for true_val, pred_val in zip(y_true, y_pred, strict=True):
        t_idx = label_to_idx.get(true_val)
        p_idx = label_to_idx.get(pred_val)
        if t_idx is not None and p_idx is not None:
            matrix[t_idx][p_idx] += 1

    total_correct = sum(matrix[i][i] for i in range(num_classes))
    accuracy = total_correct / float(n)

    precision_dict: dict[T, float] = {}
    recall_dict: dict[T, float] = {}
    f1_dict: dict[T, float] = {}
    support_dict: dict[T, int] = {}

    for i, lbl in enumerate(labels):
        tp = matrix[i][i]
        fp = sum(matrix[row][i] for row in range(num_classes)) - tp
        fn = sum(matrix[i][col] for col in range(num_classes)) - tp
        support = tp + fn
        support_dict[lbl] = support

        # Precision
        prec = (tp / float(tp + fp)) if (tp + fp) > 0 else zero_division
        precision_dict[lbl] = prec

        # Recall
        rec = (tp / float(support)) if support > 0 else zero_division
        recall_dict[lbl] = rec

        # F1
        if (prec + rec) > 0.0:
            f1 = 2.0 * (prec * rec) / (prec + rec)
        else:
            f1 = zero_division
        f1_dict[lbl] = f1

    # Macro F1
    if average_only_present:
        present_f1s = [f1_dict[lbl] for lbl in labels if support_dict[lbl] > 0]
        macro_f1 = (sum(present_f1s) / len(present_f1s)) if present_f1s else zero_division
    else:
        macro_f1 = sum(f1_dict.values()) / float(num_classes)

    # Micro F1 (equals accuracy in multiclass single-label classification)
    micro_f1 = accuracy

    return {
        "accuracy": accuracy,
        "precision": precision_dict,
        "recall": recall_dict,
        "f1": f1_dict,
        "support": support_dict,
        "macro_f1": macro_f1,
        "micro_f1": micro_f1,
        "confusion_matrix": matrix,
    }


def cluster_bootstrap_ci(
    items: Sequence[T],
    groups: Sequence[str] | None,
    metric_fn: Callable[[list[T]], float],
    n_resamples: int = 10000,
    confidence: float = 0.95,
    seed: int = 42,
) -> tuple[float, float]:
    """Calculate empirical percentile bootstrap confidence intervals.

    When `groups` is provided, performs **cluster bootstrap** resampling: whole
    probe/source groups are resampled with replacement to account for intra-cluster
    correlation, preventing variance underestimation.
    If `groups` is None, performs standard i.i.d. bootstrap.

    Note on Resample Size (B=10,000):
    Default `n_resamples=10000` substantially reduces Monte Carlo simulation error
    when estimating extreme percentiles (e.g. 2.5% and 97.5% quantiles for a 95% interval),
    reducing the coefficient of variation of the tail quantile rank from ~20% (at B=1,000)
    to ~6% (at B=10,000). However, increasing B only reduces simulation error; it does NOT
    eliminate Monte Carlo error, nor can a large B compensate for a small number of
    independent clusters K. Reliable inference cannot be claimed solely because B is large.

    Note on Cluster Count (K) and Operational Warning:
    The asymptotic validity of the cluster bootstrap relies on having a sufficient number of
    independent clusters (K -> infinity). When K is small (e.g. K < 20), cluster-bootstrap
    intervals can underestimate variance and exhibit instability. The threshold K < 20 is an
    operational warning heuristic, not a universal statistical boundary; evaluators must
    not treat bootstrap intervals as definitive when K is small.

    Args:
        items: Sequence of data points to evaluate.
        groups: Optional cluster group ID per item (e.g. probe_id or source_group).
        metric_fn: Pure function computing metric float from resampled item list.
        n_resamples: Number of bootstrap iterations (default 10,000).
        confidence: Desired coverage probability (default 0.95).
        seed: Random seed for deterministic reproducibility.

    Returns:
        tuple (ci_lower, ci_upper).
    """
    if len(items) == 0:
        raise ValueError("Cannot bootstrap an empty sequence")
    if groups is not None and len(items) != len(groups):
        raise ValueError(f"items and groups lengths must match: {len(items)} != {len(groups)}")
    if n_resamples <= 0:
        raise ValueError(f"n_resamples must be > 0, got {n_resamples}")
    if not (0.0 < confidence < 1.0):
        raise ValueError(f"confidence must be in (0, 1), got {confidence}")

    rng = random.Random(seed)

    if groups is not None:
        # Group items by group ID
        group_to_items: dict[str, list[T]] = defaultdict(list)
        for item, grp in zip(items, groups, strict=True):
            group_to_items[grp].append(item)
        unique_groups = sorted(group_to_items.keys())
        num_groups = len(unique_groups)

        bootstrap_values: list[float] = []
        for _ in range(n_resamples):
            resampled_groups = [rng.choice(unique_groups) for _ in range(num_groups)]
            resampled_sample: list[T] = []
            for g in resampled_groups:
                resampled_sample.extend(group_to_items[g])
            val = metric_fn(resampled_sample)
            if not math.isnan(val):
                bootstrap_values.append(val)
    else:
        # Standard i.i.d. bootstrap
        n = len(items)
        bootstrap_values = []
        for _ in range(n_resamples):
            resampled_sample = [rng.choice(items) for _ in range(n)]
            val = metric_fn(resampled_sample)
            if not math.isnan(val):
                bootstrap_values.append(val)

    if not bootstrap_values:
        return (float("nan"), float("nan"))

    bootstrap_values.sort()
    alpha = (1.0 - confidence) / 2.0
    low_idx = int(math.floor(alpha * len(bootstrap_values)))
    high_idx = int(math.ceil((1.0 - alpha) * len(bootstrap_values))) - 1
    low_idx = max(0, min(low_idx, len(bootstrap_values) - 1))
    high_idx = max(0, min(high_idx, len(bootstrap_values) - 1))

    return (bootstrap_values[low_idx], bootstrap_values[high_idx])


def expected_calibration_error(
    confidences: Sequence[float],
    correct_indicators: Sequence[bool],
    n_bins: int = 10,
) -> float:
    """Calculate the Expected Calibration Error (ECE).

    Partitions predicted confidence probabilities into `n_bins` equal-width bins
    across [0.0, 1.0]. Computes the weighted average difference between mean confidence
    and empirical accuracy across all populated bins.

    Formula:
        ECE = sum_{m=1}^M ( |B_m| / N ) * | acc(B_m) - conf(B_m) |

    Args:
        confidences: Predicted probability/confidence values in [0.0, 1.0].
        correct_indicators: Boolean indicator (True if prediction was correct, False otherwise).
        n_bins: Number of equal-width partition bins (default 10).

    Returns:
        ECE score in [0.0, 1.0]. 0.0 indicates perfect calibration.
    """
    if n_bins <= 0:
        raise ValueError(f"n_bins must be an integer >= 1, got {n_bins}")
    if len(confidences) != len(correct_indicators):
        raise ValueError(
            f"Lengths must match: len(confidences)={len(confidences)} != "
            f"len(correct_indicators)={len(correct_indicators)}"
        )
    n = len(confidences)
    if n == 0:
        raise ValueError("Cannot calculate ECE on empty sequences")

    # Bin boundaries
    bin_counts = [0] * n_bins
    bin_acc_sums = [0.0] * n_bins
    bin_conf_sums = [0.0] * n_bins

    for conf, correct in zip(confidences, correct_indicators, strict=True):
        if not math.isfinite(conf) or conf < 0.0 or conf > 1.0:
            raise ValueError(f"Confidence value out of range [0.0, 1.0] or non-finite: {conf}")
        val = float(conf)
        # Bin index: [0.0, 0.1) -> 0, ..., [0.9, 1.0] -> 9
        bin_idx = int(val * n_bins)
        if bin_idx >= n_bins:
            bin_idx = n_bins - 1
        bin_counts[bin_idx] += 1
        bin_conf_sums[bin_idx] += val
        bin_acc_sums[bin_idx] += 1.0 if correct else 0.0

    total_ece = 0.0
    for count, conf_sum, acc_sum in zip(bin_counts, bin_conf_sums, bin_acc_sums, strict=True):
        if count == 0:
            continue
        bin_weight = count / float(n)
        bin_avg_conf = conf_sum / float(count)
        bin_avg_acc = acc_sum / float(count)
        total_ece += bin_weight * abs(bin_avg_acc - bin_avg_conf)

    return total_ece


def _approx_norm_ppf(p: float) -> float:
    """Rational approximation for normal percent point function (quantile).

    Uses the Beasley-Springer-Moro rational approximation with absolute error < 1e-4.
    """
    if p <= 0.0 or p >= 1.0:
        raise ValueError(f"p must be in (0, 1), got {p}")

    # Standard approximation constants (Abramowitz & Stegun 26.2.23)
    c0 = 2.515517
    c1 = 0.802853
    c2 = 0.010328
    d1 = 1.432788
    d2 = 0.189269
    d3 = 0.001308

    if p < 0.5:
        t = math.sqrt(-2.0 * math.log(p))
        z = -(t - ((c2 * t + c1) * t + c0) / (((d3 * t + d2) * t + d1) * t + 1.0))
    else:
        t = math.sqrt(-2.0 * math.log(1.0 - p))
        z = t - ((c2 * t + c1) * t + c0) / (((d3 * t + d2) * t + d1) * t + 1.0)
    return z


__all__ = [
    "Z_95",
    "cluster_bootstrap_ci",
    "cohens_kappa",
    "expected_calibration_error",
    "multiclass_metrics",
    "wilson_score_interval",
]
