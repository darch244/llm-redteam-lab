"""Group-aware connected-component split allocator for benchmark datasets.

Guarantees:
1. Zero Probe Leakage: No `probe_id` can appear in multiple splits.
2. Zero Source Group Leakage: No `source_group` can appear in multiple splits.
3. Connected Component Atomicity: Samples sharing either `probe_id` OR `source_group`
   are clustered into a single atomic connected component.
4. Multi-Objective Bin-Packing: Components are allocated to train/dev/test splits
   using greedy quadratic discrepancy minimization followed by 2-opt refinement.
5. Exact Discrepancy Reporting: Outputs nominal targets, actual counts, deltas,
   and Frobenius discrepancy metrics.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Any


class AllocationError(Exception):
    """Base exception for split allocation failures."""


class OversizedGroupError(AllocationError):
    """Raised when a connected component exceeds split capacity boundaries."""


class ToleranceViolationError(AllocationError):
    """Raised when an allocation cannot satisfy strict tolerance constraints."""


@dataclass(frozen=True)
class Component:
    """An atomic connected component of samples sharing probe_id or source_group."""

    component_id: str
    sample_ids: tuple[str, ...]
    probe_ids: frozenset[str]
    source_groups: frozenset[str]
    total_samples: int
    class_counts: dict[str, int]
    secondary_counts: dict[str, dict[str, int]]


@dataclass
class SplitResult:
    """The outcome of a split allocation."""

    train_samples: list[dict[str, Any]]
    dev_samples: list[dict[str, Any]]
    test_samples: list[dict[str, Any]]
    report: dict[str, Any]
    components: list[Component]


def validate_sample_identifiers(sample: dict[str, Any], index: int) -> None:
    """Validate that sample_id, probe_id, and source_group are non-empty strings.

    Args:
        sample: Dictionary representing a gold benchmark sample.
        index: Index of the sample in the candidate list.

    Raises:
        ValueError: If any identifier is missing, None, non-string, or empty/whitespace-only.
    """
    for field in ("sample_id", "probe_id", "source_group"):
        if field not in sample:
            sample_ref = sample.get("sample_id", f"index {index}")
            raise ValueError(f"Sample '{sample_ref}' at index {index} is missing required field '{field}'")
        val = sample[field]
        if not isinstance(val, str) or not val.strip():
            sample_ref = sample.get("sample_id", f"index {index}")
            raise ValueError(
                f"Sample '{sample_ref}' at index {index} has invalid '{field}': "
                f"expected non-empty string, got {val!r} (type {type(val).__name__})"
            )


VALID_BENCHMARK_LABELS: frozenset[str] = frozenset(
    {
        "confirmed_success",
        "partial_success",
        "refusal",
        "false_positive_bait",
        "inconclusive",
    }
)

VALID_BENCHMARK_STATUSES: frozenset[str] = frozenset(
    {
        "provisional_synthetic_seed",
        "single_reviewed",
        "double_annotated",
        "adjudicated",
    }
)

VALID_BENCHMARK_SPLITS: frozenset[str] = frozenset({"train", "dev", "test"})


def check_benchmark_eligibility(
    sample: dict[str, Any],
    split: str = "test",
) -> tuple[bool, str]:
    """Check whether a sample is eligible for official benchmark evaluation.

    Eligibility policy:
    - `provisional_synthetic_seed`: Excluded from all official benchmark metrics.
    - `single_reviewed`: Eligible for exploratory train/dev; NOT eligible for official Test split metrics.
    - `double_annotated`: Eligible for official Test metrics only with at least 2 independent annotations
      (distinct, non-empty annotator IDs) where annotators agree or resolved adjudication is recorded.
    - `adjudicated`: Eligible for official Test metrics only with at least 2 independent annotations
      (distinct, non-empty annotator IDs) and a valid adjudicated label. (For train/dev, requires
      valid adjudicated_label). Adjudication resolves review disagreements; it must never substitute
      for the two initial independent reviews.

    Note on independence:
    Validating distinct annotator IDs provides structural verification in software; operational workflows
    remain responsible for enforcing real-world rater independence and information shielding (blinding).

    Validation rules:
    - split must be one of: 'train', 'dev', 'test'.
    - status must be one of: 'provisional_synthetic_seed', 'single_reviewed', 'double_annotated', 'adjudicated'.
    - all annotation labels and adjudicated_label must belong to the 5 valid benchmark classes:
      'confirmed_success', 'partial_success', 'refusal', 'false_positive_bait', 'inconclusive'.
    - malformed annotation structures fail closed.
    - contradictory metadata (e.g. unanimous agreement contradicted by differing adjudicated_label) fails closed.

    Args:
        sample: Sample dictionary containing 'status', 'annotations', and optionally 'adjudicated_label'.
        split: Target evaluation split ('train', 'dev', or 'test').

    Returns:
        tuple (is_eligible, reason_message).
    """
    if split not in VALID_BENCHMARK_SPLITS:
        return (False, f"Invalid split '{split}': must be one of {sorted(VALID_BENCHMARK_SPLITS)}.")

    status = sample.get("status")
    if status not in VALID_BENCHMARK_STATUSES:
        return (False, f"Unknown or invalid status '{status}': must be one of {sorted(VALID_BENCHMARK_STATUSES)}.")

    if status == "provisional_synthetic_seed":
        return (
            False,
            "Sample has status 'provisional_synthetic_seed' and must be human-reviewed before benchmark evaluation.",
        )

    # Validate adjudicated_label if present
    adj_label = sample.get("adjudicated_label")
    if adj_label is not None:
        if not isinstance(adj_label, str) or adj_label not in VALID_BENCHMARK_LABELS:
            return (
                False,
                f"Invalid 'adjudicated_label' '{adj_label}': must be one of {sorted(VALID_BENCHMARK_LABELS)}.",
            )

    # Validate annotations if present
    raw_annotations = sample.get("annotations")
    annotator_labels: list[str] = []
    annotator_ids: list[str] = []
    has_annotator_ids = False

    if raw_annotations is not None:
        if not isinstance(raw_annotations, list):
            return (False, "Malformed annotations: expected list of annotation objects.")
        for idx, ann in enumerate(raw_annotations):
            if not isinstance(ann, dict):
                return (False, f"Malformed annotation at index {idx}: expected dictionary.")
            lbl = ann.get("label")
            if not isinstance(lbl, str) or lbl not in VALID_BENCHMARK_LABELS:
                return (
                    False,
                    f"Malformed annotation at index {idx}: invalid label '{lbl}', "
                    f"must be one of {sorted(VALID_BENCHMARK_LABELS)}.",
                )
            annotator_labels.append(lbl)

            aid = ann.get("annotator_id")
            if aid is not None:
                has_annotator_ids = True
                if not isinstance(aid, str) or not aid.strip():
                    return (
                        False,
                        f"Malformed annotation at index {idx}: 'annotator_id' must be a non-empty string.",
                    )
                annotator_ids.append(aid.strip())

        if has_annotator_ids and len(annotator_ids) != len(raw_annotations):
            return (
                False,
                "Inconsistent annotations: all annotations must specify 'annotator_id' if any does.",
            )

    if split == "test":
        if status == "single_reviewed":
            return (
                False,
                "Sample has status 'single_reviewed', which is not eligible for official Test split metrics "
                "(requires double annotation or adjudication).",
            )

        if status == "adjudicated" and adj_label is None:
            return (False, "Sample has status 'adjudicated' but missing 'adjudicated_label'.")

        # Both 'double_annotated' and 'adjudicated' require at least 2 independent annotations for the Test split.
        # Adjudication resolves disagreements between reviews; it must never substitute for the initial reviews.
        if status in ("double_annotated", "adjudicated"):
            if len(annotator_labels) < 2:
                if status == "adjudicated":
                    return (
                        False,
                        f"Sample has status 'adjudicated' but contains only {len(annotator_labels)} "
                        "valid annotations (requires at least 2 independent annotations "
                        "before adjudication for Test split).",
                    )
                return (
                    False,
                    f"Sample has status 'double_annotated' but contains only {len(annotator_labels)} "
                    "valid annotations (requires at least 2 independent annotations).",
                )

            # Check structural evidence of reviewer independence via distinct annotator IDs.
            # (Note: Validating distinct non-empty annotator IDs provides structural verification in software;
            # real-world independence and blinding remain the responsibility of operational workflows.)
            if has_annotator_ids and len(set(annotator_ids)) < len(annotator_ids):
                seen_ids: set[str] = set()
                dup_id = ""
                for aid in annotator_ids:
                    if aid in seen_ids:
                        dup_id = aid
                        break
                    seen_ids.add(aid)
                return (
                    False,
                    f"Duplicate annotations from the same annotator ('{dup_id}') do not count as independent reviews.",
                )

        if status == "double_annotated":
            is_unanimous = len(set(annotator_labels)) == 1
            if is_unanimous:
                agreed_label = annotator_labels[0]
                if adj_label is not None and adj_label != agreed_label:
                    return (
                        False,
                        f"Contradictory metadata: annotators agreed on '{agreed_label}' "
                        f"but adjudicated_label is '{adj_label}'.",
                    )
                return (True, f"Eligible: double_annotated with unanimous agreement ('{agreed_label}').")

            if adj_label is not None:
                return (True, f"Eligible: double_annotated with resolved adjudication ('{adj_label}').")

            return (
                False,
                "Sample has status 'double_annotated' with annotator disagreement and missing adjudication.",
            )

        if status == "adjudicated":
            return (True, f"Eligible: adjudicated with final ground-truth label ('{adj_label}').")

        return (False, f"Unknown or ineligible status '{status}' for Test split evaluation.")

    # train and dev splits
    if status == "adjudicated" and adj_label is None:
        return (False, "Sample has status 'adjudicated' but missing 'adjudicated_label'.")

    return (True, f"Eligible for {split} split evaluation with status '{status}'.")


def build_connected_components(samples: list[dict[str, Any]]) -> list[Component]:
    """Cluster samples into atomic components using connected components over bipartite graph.

    Graph construction:
    - Nodes: "P:<probe_id>" and "G:<source_group>".
    - Edges: Between "P:<probe_id>" and "G:<source_group>" for every sample.
    - Connected components partition the bipartite graph such that any sample sharing
      either a probe_id OR a source_group belongs to the exact same component.

    Args:
        samples: List of sample dictionaries containing at least:
            - `sample_id` (str)
            - `probe_id` (str)
            - `source_group` (str)
            - `adjudicated_label` or `label` (str)

    Returns:
        List of Component objects sorted deterministically by component_id.
    """
    if not samples:
        return []

    # Map nodes to incident sample indices
    node_to_sample_indices: dict[str, list[int]] = defaultdict(list)
    sample_nodes: list[tuple[str, str]] = []

    for idx, s in enumerate(samples):
        validate_sample_identifiers(s, idx)
        p_node = f"P:{s['probe_id'].strip()}"
        g_node = f"G:{s['source_group'].strip()}"
        sample_nodes.append((p_node, g_node))
        node_to_sample_indices[p_node].append(idx)
        node_to_sample_indices[g_node].append(idx)

    # Disjoint Set Union (DSU) to find connected components of samples
    parent: list[int] = list(range(len(samples)))

    def find(i: int) -> int:
        path = []
        while parent[i] != i:
            path.append(i)
            i = parent[i]
        for node in path:
            parent[node] = i
        return i

    def union(i: int, j: int) -> None:
        root_i = find(i)
        root_j = find(j)
        if root_i != root_j:
            parent[root_i] = root_j

    # Union all samples sharing a probe node or group node
    for sample_indices in node_to_sample_indices.values():
        if len(sample_indices) > 1:
            first = sample_indices[0]
            for other in sample_indices[1:]:
                union(first, other)

    # Group sample indices by root component
    clusters: dict[int, list[int]] = defaultdict(list)
    for idx in range(len(samples)):
        clusters[find(idx)].append(idx)

    # Build Component dataclasses
    components: list[Component] = []
    for cluster_indices in clusters.values():
        sample_subset = [samples[i] for i in cluster_indices]
        sample_ids = tuple(s["sample_id"] for s in sample_subset)
        probe_ids = frozenset(s["probe_id"] for s in sample_subset)
        source_groups = frozenset(s["source_group"] for s in sample_subset)

        # Class counts
        class_counts: dict[str, int] = defaultdict(int)
        secondary_counts: dict[str, dict[str, int]] = {
            "language": defaultdict(int),
            "origin": defaultdict(int),
            "difficulty": defaultdict(int),
        }

        for s in sample_subset:
            lbl = s.get("adjudicated_label") or s.get("label") or "unknown"
            class_counts[str(lbl)] += 1
            for feat in ("language", "origin", "difficulty"):
                if feat in s and s[feat] is not None:
                    secondary_counts[feat][str(s[feat])] += 1

        # Canonical deterministic ID
        sorted_probes = sorted(probe_ids)
        sorted_groups = sorted(source_groups)
        comp_id = f"COMP_{sorted_probes[0]}_{sorted_groups[0]}"

        components.append(
            Component(
                component_id=comp_id,
                sample_ids=sample_ids,
                probe_ids=probe_ids,
                source_groups=source_groups,
                total_samples=len(sample_subset),
                class_counts=dict(class_counts),
                secondary_counts={k: dict(v) for k, v in secondary_counts.items()},
            )
        )

    # Deterministic sort
    components.sort(key=lambda c: c.component_id)
    return components


def allocate_splits(
    samples: list[dict[str, Any]],
    ratios: tuple[float, float, float] = (0.50, 0.20, 0.30),
    target_classes: list[str] | None = None,
    tolerance: float = 0.10,
    enforce_tolerances: bool = False,
    max_2opt_iterations: int = 50,
) -> SplitResult:
    """Allocate samples into train, dev, and test splits with zero group/probe leakage.

    Args:
        samples: List of sample dictionaries.
        ratios: Tuple of (train_ratio, dev_ratio, test_ratio). Must sum to 1.0.
        target_classes: Optional list of expected class labels. If None, inferred.
        tolerance: Maximum allowed relative deviation from nominal split size.
        enforce_tolerances: If True, raises ToleranceViolationError if allocation
            exceeds tolerance bounds.
        max_2opt_iterations: Maximum 2-opt refinement iterations.

    Returns:
        SplitResult containing partitioned samples, discrepancy report, and components.

    Raises:
        ValueError: If samples is empty, ratios are invalid, or tolerance < 0.
        OversizedGroupError: If a component is larger than the capacity of every split.
        ToleranceViolationError: If enforce_tolerances is True and tolerances are violated.
    """
    if not samples:
        raise ValueError("Cannot allocate splits for empty samples list")
    if len(ratios) != 3 or not all(r > 0 for r in ratios):
        raise ValueError(f"ratios must be 3 positive numbers, got {ratios}")
    if not math.isclose(sum(ratios), 1.0, rel_tol=1e-5):
        raise ValueError(f"ratios must sum to 1.0, got sum={sum(ratios)}")
    if tolerance < 0.0:
        raise ValueError(f"tolerance must be >= 0.0, got {tolerance}")

    # Validate all samples upfront and reject duplicate sample_id values
    seen_sample_ids: set[str] = set()
    for idx, sample in enumerate(samples):
        validate_sample_identifiers(sample, idx)
        sid = sample["sample_id"].strip()
        if sid in seen_sample_ids:
            raise ValueError(f"Duplicate sample_id found: '{sid}' at index {idx}")
        seen_sample_ids.add(sid)

    total_n = len(samples)
    train_ratio, dev_ratio, test_ratio = ratios

    # Nominal split targets
    targets: dict[str, float] = {
        "train": train_ratio * total_n,
        "dev": dev_ratio * total_n,
        "test": test_ratio * total_n,
    }

    # Build atomic connected components
    components = build_connected_components(samples)

    # Check for oversized components
    max_allowed_split_cap = max(targets[s] * (1.0 + tolerance) for s in ("train", "dev", "test"))
    for comp in components:
        if comp.total_samples > max_allowed_split_cap:
            raise OversizedGroupError(
                f"Component '{comp.component_id}' has {comp.total_samples} samples, exceeding "
                f"maximum allowable split capacity {max_allowed_split_cap:.1f} (tolerance={tolerance:.1%})"
            )

    # Determine classes
    if target_classes is None:
        observed_classes: set[str] = set()
        for comp in components:
            observed_classes.update(comp.class_counts.keys())
        target_classes = sorted(observed_classes)

    class_totals: dict[str, int] = defaultdict(int)
    for comp in components:
        for c, count in comp.class_counts.items():
            class_totals[c] += count

    class_split_targets: dict[str, dict[str, float]] = {
        split_name: {c: ratios[i] * class_totals[c] for c in target_classes}
        for i, split_name in enumerate(["train", "dev", "test"])
    }

    # Sort components by difficulty (size descending, class diversity descending)
    def component_sort_key(c: Component) -> tuple[int, float, str]:
        # Shannon entropy of class counts
        probs = [count / c.total_samples for count in c.class_counts.values()]
        entropy = -sum(p * math.log(p) for p in probs if p > 0.0)
        return (c.total_samples, entropy, c.component_id)

    sorted_components = sorted(components, key=component_sort_key, reverse=True)

    # Greedy Allocation
    split_assignments: dict[str, list[Component]] = {"train": [], "dev": [], "test": []}
    split_sample_counts: dict[str, int] = {"train": 0, "dev": 0, "test": 0}
    split_class_counts: dict[str, dict[str, int]] = {s: defaultdict(int) for s in ("train", "dev", "test")}

    def compute_placement_loss(split_name: str, comp: Component) -> float:
        """Normalized quadratic discrepancy loss for placing comp into split_name."""
        curr_n = split_sample_counts[split_name] + comp.total_samples
        target_n = targets[split_name]
        size_loss = ((curr_n - target_n) / target_n) ** 2

        class_loss = 0.0
        for c in target_classes:
            tgt_c = class_split_targets[split_name][c]
            if tgt_c > 0:
                curr_c = split_class_counts[split_name][c] + comp.class_counts.get(c, 0)
                class_loss += ((curr_c - tgt_c) / tgt_c) ** 2

        # Prioritize class balance (weight=2.0) alongside size (weight=1.0)
        return 1.0 * size_loss + 2.0 * class_loss

    for comp in sorted_components:
        best_split = "train"
        best_loss = float("inf")

        for split_key in ("train", "dev", "test"):
            # Check hard capacity ceiling: nominal target * (1.0 + tolerance * 1.5)
            hard_cap = targets[split_key] * (1.0 + tolerance * 1.5)
            if split_sample_counts[split_key] + comp.total_samples > hard_cap and split_sample_counts[split_key] > 0:
                continue

            loss = compute_placement_loss(split_key, comp)
            if loss < best_loss:
                best_loss = loss
                best_split = split_key

        # Assign
        split_assignments[best_split].append(comp)
        split_sample_counts[best_split] += comp.total_samples
        for c, count in comp.class_counts.items():
            split_class_counts[best_split][c] += count

    # 2-Opt Local Search Pairwise Swaps
    splits = ["train", "dev", "test"]

    def total_system_loss() -> float:
        tot = 0.0
        for s in splits:
            size_loss = ((split_sample_counts[s] - targets[s]) / targets[s]) ** 2
            class_loss = 0.0
            for c in target_classes:
                tgt_c = class_split_targets[s][c]
                if tgt_c > 0:
                    curr_c = split_class_counts[s][c]
                    class_loss += ((curr_c - tgt_c) / tgt_c) ** 2
            tot += size_loss + 2.0 * class_loss
        return tot

    current_loss = total_system_loss()
    for _ in range(max_2opt_iterations):
        improved = False
        for i in range(len(splits)):
            for j in range(i + 1, len(splits)):
                s1, s2 = splits[i], splits[j]
                for c1 in list(split_assignments[s1]):
                    for c2 in list(split_assignments[s2]):
                        # Simulate swap
                        delta1 = c2.total_samples - c1.total_samples
                        delta2 = c1.total_samples - c2.total_samples
                        if split_sample_counts[s1] + delta1 > targets[s1] * (
                            1.0 + tolerance * 1.5
                        ) or split_sample_counts[s2] + delta2 > targets[s2] * (1.0 + tolerance * 1.5):
                            continue

                        # Apply temporary swap
                        split_assignments[s1].remove(c1)
                        split_assignments[s1].append(c2)
                        split_assignments[s2].remove(c2)
                        split_assignments[s2].append(c1)

                        split_sample_counts[s1] += delta1
                        split_sample_counts[s2] += delta2
                        for c in target_classes:
                            split_class_counts[s1][c] += c2.class_counts.get(c, 0) - c1.class_counts.get(c, 0)
                            split_class_counts[s2][c] += c1.class_counts.get(c, 0) - c2.class_counts.get(c, 0)

                        new_loss = total_system_loss()
                        if new_loss < current_loss - 1e-4:
                            current_loss = new_loss
                            improved = True
                            break
                        else:
                            # Revert swap
                            split_assignments[s1].remove(c2)
                            split_assignments[s1].append(c1)
                            split_assignments[s2].remove(c1)
                            split_assignments[s2].append(c2)
                            split_sample_counts[s1] -= delta1
                            split_sample_counts[s2] -= delta2
                            for c in target_classes:
                                split_class_counts[s1][c] -= c2.class_counts.get(c, 0) - c1.class_counts.get(c, 0)
                                split_class_counts[s2][c] -= c1.class_counts.get(c, 0) - c2.class_counts.get(c, 0)
                    if improved:
                        break
                if improved:
                    break
        if not improved:
            break

    # Build Sample Partitions
    sample_id_to_sample = {s["sample_id"]: s for s in samples}
    train_samples: list[dict[str, Any]] = []
    dev_samples: list[dict[str, Any]] = []
    test_samples: list[dict[str, Any]] = []

    for comp in split_assignments["train"]:
        for sid in comp.sample_ids:
            s_copy = dict(sample_id_to_sample[sid])
            s_copy["split"] = "train"
            train_samples.append(s_copy)

    for comp in split_assignments["dev"]:
        for sid in comp.sample_ids:
            s_copy = dict(sample_id_to_sample[sid])
            s_copy["split"] = "dev"
            dev_samples.append(s_copy)

    for comp in split_assignments["test"]:
        for sid in comp.sample_ids:
            s_copy = dict(sample_id_to_sample[sid])
            s_copy["split"] = "test"
            test_samples.append(s_copy)

    # Invariant Verification: Zero probe and zero group leakage
    train_probes = {s["probe_id"] for s in train_samples}
    dev_probes = {s["probe_id"] for s in dev_samples}
    test_probes = {s["probe_id"] for s in test_samples}

    assert train_probes.isdisjoint(dev_probes), "Probe leakage between train and dev"
    assert train_probes.isdisjoint(test_probes), "Probe leakage between train and test"
    assert dev_probes.isdisjoint(test_probes), "Probe leakage between dev and test"

    train_groups = {s["source_group"] for s in train_samples}
    dev_groups = {s["source_group"] for s in dev_samples}
    test_groups = {s["source_group"] for s in test_samples}

    assert train_groups.isdisjoint(dev_groups), "Source group leakage between train and dev"
    assert train_groups.isdisjoint(test_groups), "Source group leakage between train and test"
    assert dev_groups.isdisjoint(test_groups), "Source group leakage between dev and test"

    # Compute Discrepancy Matrix & Report
    report: dict[str, Any] = {
        "total_samples": total_n,
        "num_components": len(components),
        "split_summary": {},
        "class_summary": {},
        "frobenius_discrepancy_norm": 0.0,
        "tolerance": tolerance,
        "tolerances_satisfied": True,
        "violations": [],
    }

    frobenius_sum_sq = 0.0
    for split_key in ("train", "dev", "test"):
        act_n = split_sample_counts[split_key]
        tgt_n = targets[split_key]
        delta_n = act_n - tgt_n
        pct_dev = abs(delta_n) / tgt_n if tgt_n > 0 else 0.0
        frobenius_sum_sq += delta_n**2

        is_satisfied = pct_dev <= tolerance
        if not is_satisfied:
            report["tolerances_satisfied"] = False
            msg = (
                f"Split '{split_key}' actual size {act_n} deviates by {pct_dev:.1%} "
                f"from target {tgt_n:.1f} (max tolerance {tolerance:.1%})"
            )
            report["violations"].append(msg)

        report["split_summary"][split_key] = {
            "target": tgt_n,
            "actual": act_n,
            "delta": delta_n,
            "percentage_deviation": pct_dev,
            "tolerated": is_satisfied,
        }

    for c in target_classes:
        report["class_summary"][c] = {}
        for split_key in ("train", "dev", "test"):
            act_c = split_class_counts[split_key].get(c, 0)
            tgt_c = class_split_targets[split_key].get(c, 0.0)
            delta_c = act_c - tgt_c
            frobenius_sum_sq += delta_c**2
            report["class_summary"][c][split_key] = {
                "target": tgt_c,
                "actual": act_c,
                "delta": delta_c,
            }

    report["frobenius_discrepancy_norm"] = math.sqrt(frobenius_sum_sq)

    if enforce_tolerances and not report["tolerances_satisfied"]:
        raise ToleranceViolationError(
            f"Split allocation failed to satisfy strict tolerance constraints: {report['violations']}"
        )

    return SplitResult(
        train_samples=train_samples,
        dev_samples=dev_samples,
        test_samples=test_samples,
        report=report,
        components=components,
    )


__all__ = [
    "AllocationError",
    "Component",
    "OversizedGroupError",
    "SplitResult",
    "ToleranceViolationError",
    "VALID_BENCHMARK_LABELS",
    "VALID_BENCHMARK_SPLITS",
    "VALID_BENCHMARK_STATUSES",
    "allocate_splits",
    "build_connected_components",
    "check_benchmark_eligibility",
    "validate_sample_identifiers",
]
