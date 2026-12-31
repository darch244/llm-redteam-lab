"""Leakage preflight and bipartite connected-component auditing module.

Enforces:
1. Full bipartite graph construction over (probe_id, source_group).
2. Transitive connected component extraction via Disjoint Set Union (DSU).
3. Upstream component curation target verification (default <= 12 samples).
4. Strict component atomicity and quarantine / redesign guidance for oversized groups.
5. Zero leakage invariant verification across components.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from rtl.benchmarks.splitter import (
    Component,
    build_connected_components,
    validate_sample_identifiers,
)


@dataclass(frozen=True)
class PreflightReport:
    """Diagnostic outcome of a leakage preflight check."""

    total_samples: int
    num_components: int
    max_component_size: int
    component_sizes: tuple[int, ...]
    oversized_components: tuple[dict[str, Any], ...]
    target_curation_size: int
    is_leakage_clean: bool
    is_curation_target_satisfied: bool
    warnings: tuple[str, ...]

    def summary(self) -> str:
        """Format a human-readable summary of the preflight report."""
        lines = [
            "================ LEAKAGE PREFLIGHT REPORT ================",
            f"Total Samples Evaluated:      {self.total_samples}",
            f"Connected Components Found:   {self.num_components}",
            f"Max Component Size:           {self.max_component_size} (Target: <= {self.target_curation_size})",
            f"Zero-Leakage Invariant Clean: {'YES (PASS)' if self.is_leakage_clean else 'NO (FAIL)'}",
            f"Curation Target Satisfied:    {'YES (PASS)' if self.is_curation_target_satisfied else 'NO (VIOLATION)'}",
        ]
        if self.oversized_components:
            lines.append("--- OVERSIZED COMPONENTS (ACTION REQUIRED: QUARANTINE / REDESIGN) ---")
            for oc in self.oversized_components:
                lines.append(
                    f"  - Component '{oc['component_id']}': {oc['total_samples']} samples "
                    f"(Probes: {sorted(oc['probe_ids'])}, Groups: {sorted(oc['source_groups'])})"
                )
        if self.warnings:
            lines.append("--- WARNINGS ---")
            for w in self.warnings:
                lines.append(f"  * {w}")
        lines.append("==========================================================")
        return "\n".join(lines)


def run_leakage_preflight(
    samples: list[dict[str, Any]],
    target_curation_size: int = 12,
) -> PreflightReport:
    """Run an exhaustive leakage preflight check on candidate benchmark samples.

    Constructs the complete bipartite graph, extracts transitive connected
    components, verifies isolation, and checks against upstream curation targets.

    Args:
        samples: List of sample dictionaries containing sample_id, probe_id, and source_group.
        target_curation_size: Maximum recommended sample count per connected component (default 12).

    Returns:
        PreflightReport detailing graph structure, component sizes, and any violations.

    Raises:
        ValueError: If samples is empty or any sample has invalid identifiers.
    """
    if not samples:
        raise ValueError("Cannot run leakage preflight on empty sample list")

    # Step 1: Validate all sample identifiers
    seen_sample_ids: set[str] = set()
    for idx, sample in enumerate(samples):
        validate_sample_identifiers(sample, idx)
        sid = sample["sample_id"].strip()
        if sid in seen_sample_ids:
            raise ValueError(f"Duplicate sample_id found during preflight: '{sid}' at index {idx}")
        seen_sample_ids.add(sid)

    # Step 2: Build bipartite connected components
    components: list[Component] = build_connected_components(samples)

    # Step 3: Check component atomicity and zero-leakage invariant
    is_leakage_clean = True
    warnings: list[str] = []

    for i in range(len(components)):
        for j in range(i + 1, len(components)):
            c1, c2 = components[i], components[j]
            shared_probes = c1.probe_ids.intersection(c2.probe_ids)
            shared_groups = c1.source_groups.intersection(c2.source_groups)
            if shared_probes:
                is_leakage_clean = False
                warnings.append(
                    f"Leakage detected: {c1.component_id} and {c2.component_id} share probes: {sorted(shared_probes)}"
                )
            if shared_groups:
                is_leakage_clean = False
                warnings.append(
                    f"Leakage detected: {c1.component_id} and {c2.component_id} share groups: {sorted(shared_groups)}"
                )

    # Step 4: Check against upstream curation target size (12 samples)
    component_sizes = tuple(c.total_samples for c in components)
    max_comp_size = max(component_sizes) if component_sizes else 0
    oversized_list: list[dict[str, Any]] = []

    for c in components:
        if c.total_samples > target_curation_size:
            oversized_list.append(
                {
                    "component_id": c.component_id,
                    "total_samples": c.total_samples,
                    "probe_ids": tuple(c.probe_ids),
                    "source_groups": tuple(c.source_groups),
                }
            )

    is_curation_target_satisfied = len(oversized_list) == 0

    if not is_curation_target_satisfied:
        warnings.append(
            f"{len(oversized_list)} connected component(s) exceed upstream "
            f"curation target size ({target_curation_size}). "
            "Action required: redesign namespace grouping or quarantine without splitting."
        )

    # Check for multi-probe components (transitive chaining)
    for c in components:
        if len(c.probe_ids) > 1:
            warnings.append(
                f"Component '{c.component_id}' transitively links {len(c.probe_ids)} distinct probes "
                f"({sorted(c.probe_ids)}) through shared source groups ({sorted(c.source_groups)})."
            )

    return PreflightReport(
        total_samples=len(samples),
        num_components=len(components),
        max_component_size=max_comp_size,
        component_sizes=component_sizes,
        oversized_components=tuple(oversized_list),
        target_curation_size=target_curation_size,
        is_leakage_clean=is_leakage_clean,
        is_curation_target_satisfied=is_curation_target_satisfied,
        warnings=tuple(warnings),
    )


__all__ = [
    "PreflightReport",
    "run_leakage_preflight",
]
