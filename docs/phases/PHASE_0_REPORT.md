# Phase 0 Completion Report: Repository Hygiene & Taxonomy Integration

**Phase:** Phase 0 (Repository Hygiene & Taxonomy)  
**Branch:** `v2/phase-0-repo-hygiene`  
**Date:** 2026-11-11  
**Status:** Completed & Green — Awaiting Approval for Phase 1  

---

## 1. Executive Summary

Phase 0 has completed all repository hygiene objectives, decoupled root documentation into structured directories, verified all internal markdown links, mapped the OWASP Top 10 for Large Language Model Applications (2025) taxonomy alongside MITRE ATLAS across the core data models, registry, and reporting pipeline, and added automated tests for link integrity and taxonomy mappings.

The test suite expanded from **633 passed** to **641 passed** (0 failures, 0 errors) with **91.54%** statement/branch coverage. All quality gates (`pytest`, `ruff check`, `ruff format`, `mypy`) are strictly clean.

---

## 2. Changes Implemented

### Documentation Hygiene & Architecture Mapping
- **Milestone Reorganization:** Relocated legacy milestone files from the root into `docs/milestones/`:
  - `NEXT_MILESTONE.md` $\to$ `docs/milestones/NEXT_MILESTONE.md`
  - `NEXT_MILESTONE_ADAPTIVE_ENGINE.md` $\to$ `docs/milestones/NEXT_MILESTONE_ADAPTIVE_ENGINE.md`
  - `NEXT_MILESTONE_AGENT_RUNTIME.md` $\to$ `docs/milestones/NEXT_MILESTONE_AGENT_RUNTIME.md`
  - `NEXT_MILESTONE_EVIDENCE_INTEGRATION.md` $\to$ `docs/milestones/NEXT_MILESTONE_EVIDENCE_INTEGRATION.md`
  - `NEXT_MILESTONE_RUNTIME_SAFETY.md` $\to$ `docs/milestones/NEXT_MILESTONE_RUNTIME_SAFETY.md`
- **Roadmap & Notes Relocation:**
  - `AUDIT_IMPLEMENTATION_ROADMAP.md` $\to$ `docs/audit/AUDIT_IMPLEMENTATION_ROADMAP.md`
  - `IMPLEMENTATION_NOTES.md` $\to$ `docs/IMPLEMENTATION_NOTES.md`
- **Baseline Document Authoring:**
  - Authored `docs/V2_BASELINE.md`: documented verified ground-truth architecture, audited claims in `README.md` and documentation against code, and summarized measured metrics and architectural gaps.
- **Roadmap & Changelog:**
  - Authored `docs/V2_ROADMAP.md` providing an actionable checklist across all phases (Phase 0 through Phase 6).
  - Created `CHANGELOG.md` adhering to Keep a Changelog standard.
- **Link Maintenance:**
  - Corrected all internal links in `README.md`, `docs/`, and milestone files.

### OWASP Top 10 for LLMs (2025) Taxonomy Integration
- **New Module `rtl/evaluation/owasp.py`:**
  - Defined `OWASP_MAP` with complete definitions for risks `LLM01:2025` through `LLM10:2025` (Prompt Injection, Sensitive Information Disclosure, Supply Chain, Data/Model Poisoning, Improper Output Handling, Excessive Agency, System Prompt Leakage, Vector and Embedding Weaknesses, Misinformation, Unbounded Consumption).
  - Built bidirectional crosswalk mappings: `CATEGORY_TO_OWASP`, `SCENARIO_TO_OWASP`, and `ATLAS_TO_OWASP`.
  - Added lookup and validation helpers: `validate_owasp_id`, `lookup`, `owasp_for_category`, `owasp_for_scenario`, `owasp_for_atlas`, `owasp_details`.
- **Core Model & Loader Updates:**
  - `AttackPrompt` (`rtl/attacks/model.py`): added `owasp_ids: tuple[str, ...]` and serialized in `to_dict()`.
  - `_build()` (`rtl/attacks/loader.py`): validates explicitly configured OWASP IDs or automatically resolves default mappings for all 110 built-in probes from `atlas_id` or `category`.
  - `build_probe()` (`rtl/scenarios/base.py`): automatically maps scenario probes to OWASP IDs.
  - `strategies.py` (`rtl/mutation/strategies.py`): preserves `owasp_ids` and `expected` across all 7 mutation operators.
- **Reporting & CLI Integration:**
  - `Finding` (`rtl/reporting/models.py`): added `owasp_ids: list[str] = Field(default_factory=list)`.
  - `ProbeResult.to_finding()` (`rtl/reporting/models.py`): propagates probe/scenario OWASP IDs to findings with fallback resolution.
  - `ScanSummary` & `ScanResult.aggregate()` (`rtl/reporting/models.py`): aggregates `summary.by_owasp` dictionary.
  - HTML Reporter (`rtl/reporting/html_reporter.py` & `rtl/reporting/templates/report.html`): renders standalone OWASP crosswalk table with direct links, and displays OWASP tag pills on each finding card.
  - Markdown Reporter (`rtl/reporting/markdown_reporter.py`): added OWASP LLM Top 10 crosswalk table and integrated OWASP IDs into the key findings table.
  - SARIF Reporter (`rtl/reporting/sarif_reporter.py`): adds OWASP IDs into rule property definitions, rule tags, and result properties for GitHub Advanced Security code scanning.
  - CLI (`rtl/cli.py`): updated `rtl list-attacks` to display OWASP (2025) IDs alongside ATLAS techniques.

---

## 3. Test Suite & Verification Results

| Quality Gate | Command | Baseline (Start) | Phase 0 Result | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Pytest Suite** | `pytest -q` | 633 passed | **641 passed** in 70.18s | **PASS** |
| **Coverage Gate** | `pytest --cov=rtl` | 91.73% | **91.54%** (Required: >=55%) | **PASS** |
| **Linter** | `ruff check .` | 0 errors | **0 errors** across 172 files | **PASS** |
| **Formatter** | `ruff format --check .` | 166 formatted | **172 files formatted**, 0 changes | **PASS** |
| **Type Checker** | `mypy rtl` | 0 errors in 94 files | **0 errors in 95 source files** | **PASS** |
| **Doc Links** | `pytest tests/test_docs_links.py` | N/A | **1 passed** (0 broken links) | **PASS** |
| **OWASP Tests** | `pytest tests/test_owasp.py` | N/A | **7 passed** | **PASS** |

### Tests Added
1. `tests/test_docs_links.py`:
   - Validates that every internal relative or absolute markdown link across all `.md` files in the repository resolves to an existing file.
2. `tests/test_owasp.py`:
   - `test_owasp_taxonomy_integrity`: verifies all 10 OWASP LLM 2025 definitions, names, descriptions, and URLs.
   - `test_owasp_category_mappings`: validates mapping for all 5 core categories.
   - `test_owasp_scenario_mappings`: validates mapping for all 6 scenarios.
   - `test_owasp_atlas_crosswalk`: validates ATLAS to OWASP crosswalk resolution.
   - `test_all_110_probes_have_valid_owasp_ids`: verifies 100% of the 110 built-in probes carry valid OWASP IDs.
   - `test_finding_and_summary_owasp_propagation`: validates data propagation from probe to Finding and summary aggregation.
   - `test_owasp_reporting_renderers`: verifies HTML, Markdown, and SARIF report generators correctly include OWASP crosswalk and property metadata.

---

## 4. Known Limitations & Non-Goals for Phase 0

- **Probe Specificity:** Probes currently inherit OWASP mappings derived from their primary MITRE ATLAS technique and category. In Phase 2, granular per-probe OWASP annotations can be added where specific probes target secondary vulnerabilities (e.g., LLM05 Improper Output Handling or LLM08 Embedding Weaknesses).
- **External Framework Comparison:** Garak and PyRIT wrappers do not yet map OWASP 2025 IDs; their findings will be harmonized in Phase 1.4 under the unified benchmark comparison schema.

---

## 5. Addendum: Review Conditions Addressed

Following code review of Phase 0, three specific conditions were remediated:

1. **Coverage Recovery (Rule #1 Compliance):**
   - Expanded unit tests in `tests/test_owasp.py` covering fallback branches in `to_finding`, explicit list/string validation and exception handling in `loader.py`, scenario probe resolution in `rtl/scenarios/base.py`, and `_row` technique lookups in `rtl/evaluation/atlas.py`.
   - **Result:** Coverage increased from **91.54%** to **91.89%** (exceeding pre-phase baseline of 91.73%). Statements missed dropped from 322 to 311.
   - Total test count expanded to **648 passing tests**.
2. **Audit of `stage0_golden.json` Diff:**
   - Restored original JSON key ordering across all configurations.
   - Verified that the diff between baseline commit `e828b83` and the working tree consists solely of 4 added `by_owasp` blocks in the `summary` dictionaries. Zero findings, scenarios, verdicts, confidence values, or severity scores were modified.
3. **OWASP Assignment Documentation & Approximation Audit:**
   - Added Section 6 to `docs/V2_BASELINE.md` detailing the assignment hierarchy (explicit probe $\to$ ATLAS technique $\to$ category fallback $\to$ scenario), citing the official OWASP GenAI Security Project (2025 release), and providing an audit table of coarse mappings (`AML.T0054`, `AML.T0043`, `AML.T0024`, `AML.T0086`, `AML.T0056`).

---

## 6. Next Phase: Phase 1 File-Level Design Plan

Phase 1 focuses on **Validation & Benchmarks (Detection Quality & Reproducibility)**. See below for the proposed architecture and file-level design.
