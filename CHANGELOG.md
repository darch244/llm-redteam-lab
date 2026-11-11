# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- OWASP Top 10 for LLM Applications (2025) taxonomy integration (`rtl/evaluation/owasp.py`).
- OWASP crosswalk tables in HTML and Markdown report generators.
- OWASP ID property mappings in SARIF export for CI/CD security tracking.
- Automated document link verification test suite (`tests/test_docs_links.py`).
- Dedicated unit tests for OWASP taxonomy validation and report mapping (`tests/test_owasp.py`).
- V2 Architecture Baseline specification (`docs/V2_BASELINE.md`).
- V2 Evolution Roadmap with comprehensive task tracking (`docs/V2_ROADMAP.md`).

### Changed
- Reorganized documentation structure: relocated root milestone files into `docs/milestones/` and roadmaps into `docs/audit/`.
- Updated test counts and coverage reporting in documentation to match verified ground truth (633 passing tests, 91.73% coverage).
- Enhanced `AttackPrompt` and `Finding` models with `owasp_ids` support.

## [0.1.0] - 2026-11-10

### Added
- 110 MITRE ATLAS-mapped adversarial probes across 5 core categories.
- Autonomous Expected Value (EV) adaptive attack planner (`--planner ev_adaptive`).
- Multi-dimensional budget enforcement (probes, turns, prompt/output tokens, cost, execution time).
- Cryptographic Merkle-like Evidence DAG with SHA-256 node integrity verification.
- Four-tier confirmation policy (Suspected -> Corroborated -> Confirmed -> Disproven).
- Active and passive target capability profiling across 16 capability dimensions.
- Deterministic offline replay with bit-exact manifest execution and budget enforcement.
- Multi-target comparative campaigns with per-target budget isolation and checkpointing.
- Same-target security regression diffing and cross-target architectural comparison (`rtl diff`).
- Bounded simulated tool execution and agent runtime sandboxing.
- Multi-step attack scenarios (Agent Browsing, RAG Poisoning, Memory Poisoning, Tool Poisoning, Conversation Jailbreak).
- Pluggable targets (OpenAI, Anthropic, Ollama, deterministic Mock, and Replay).
- External engine wrappers for NVIDIA Garak and Microsoft PyRIT.
- Multi-format report generation (standalone HTML, machine-readable JSON, OASIS SARIF v2.1.0, GitHub-Flavored Markdown, PDF via ReportLab).
- Secret scrubbing pipeline redacting sensitive API keys and tokens across all reports and logs.
