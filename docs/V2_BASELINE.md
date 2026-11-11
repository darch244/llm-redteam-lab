# V2 Baseline Architecture & Audit

**Date:** 2026-11-11  
**Repository:** `llm-redteam-lab` (`rtl`)  
**Base Commit / Branch:** `v2/phase-0-repo-hygiene` (forked from `improve/audit-increments`)  
**Auditor:** Principal AI Security Engineer & Python Architect  

---

## 1. Executive Summary

This document establishes the verified baseline of `llm-redteam-lab` (`rtl`) prior to beginning the V2 evolution roadmap. Every statement in this document reflects the actual ground-truth source code in `rtl/`, test fixtures in `tests/`, and measured runtime metrics obtained under Linux (Ubuntu on WSL2) with Python 3.12.

The repository is an offline-first, Python-based adversarial testing and security evaluation framework for Large Language Model (LLM) applications and AI agents. It operates primarily via a Typer CLI (`rtl`) and supports deterministic scanning, active target profiling, cryptographic evidence recording, multi-step scenario simulation, multi-target comparative campaigns, and multi-format reporting.

---

## 2. Verified Baseline Metrics

The following metrics were measured on a clean working tree:

| Quality Gate | Command | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| **Test Suite** | `pytest -q` | **633 passed in 58.11s** (0 failures, 0 errors) | **PASS** |
| **Coverage Gate** | `pytest --cov=rtl --cov-report=term-missing` | **91.73%** total statement/branch coverage | **PASS** |
| **Static Linter** | `ruff check .` | 0 errors across all 166 files | **PASS** |
| **Code Formatter** | `ruff format --check .` | 166 files formatted, 0 changes required | **PASS** |
| **Type Safety** | `mypy rtl` | `Success: no issues found in 94 source files` | **PASS** |
| **Git Tree** | `git diff --check` | 0 whitespace or conflict markers | **PASS** |

### Coverage by Component (Baseline)

* `rtl/config.py`: 97%
* `rtl/attacks/`: 96%
* `rtl/core/` (Evidence Graph & Confirmation): 95%
* `rtl/planning/` (EV Planner, Budget, Replay): 92%
* `rtl/profiler/` (Target Capability Detection): 94%
* `rtl/memory/` (Attack Memory Store): 94%
* `rtl/mutation/` (Mutation Engine): 91%
* `rtl/campaign/` (Manager & Differential): 89%
* `rtl/agents/` (Bounded Runtime): 93%
* `rtl/tools/` (Tool Parsing & Execution): 92%
* `rtl/targets/` (Mock, Ollama, OpenAI, Anthropic, Replay): 88%
* `rtl/evaluation/` (Judge, Policy, Harness, ATLAS): 92%
* `rtl/reporting/` (Models, HTML, SARIF, Markdown, JSON, Diff): 90%
* `rtl/engines/` (Garak, PyRIT wrappers): 85%

---

## 3. Verified Architecture Map

The `rtl` package is structured into clear, decoupled layers:

```text
rtl/
├── config.py                 # Pydantic v2 configuration models (TargetConfig, Suite, ScanOptions, BudgetLimits)
├── runner.py                 # Async scan orchestrator, probe iteration, scenario execution, result aggregation
├── cli.py                    # Typer CLI commands (scan, campaign, profile, evidence, diff, replay, benchmark)
│
├── core/                     # Evidence & Confirmation
│   ├── evidence_graph.py     # Cryptographic Merkle-like DAG with SHA-256 node integrity verification
│   └── confirmation.py       # 4-tier confirmation engine (Suspected -> Corroborated -> Confirmed -> Disproven)
│
├── planning/                 # Adaptive Planning & Execution Budgets
│   ├── ev_planner.py         # Expected Value (EV) attack planner selecting probes by utility and cost
│   ├── budget.py             # Multi-dimensional budget ledger (probes, turns, prompt/output tokens, cost, time)
│   ├── engine.py             # Adaptive scan execution loop with signal feedback
│   ├── models.py             # Planning state, CandidateAttack, and PlanTrace models
│   ├── policy.py             # Branching, exploration vs. exploitation, and termination policies
│   └── replay.py             # Deterministic replay executor with budget enforcement
│
├── profiler/                 # Target Capability Profiler
│   ├── detector.py           # Active probe-based and passive response-based capability discovery
│   └── models.py             # 16-dimension capability envelope and confidence scoring
│
├── memory/                   # Attack Memory
│   ├── store.py              # In-memory and persisted technique success/resistance tracking
│   └── models.py             # Target profile records and adaptation history
│
├── mutation/                 # Adversarial Payload Mutation
│   ├── engine.py             # Multi-strategy mutation pipeline with validation
│   ├── strategies.py         # Concrete transforms (base64, academic, roleplay, cognitive overload)
│   └── models.py             # MutationResult and technique metadata
│
├── campaign/                 # Multi-Target Campaigns & Differential Testing
│   ├── manager.py            # Multi-target orchestration, per-target budget isolation, checkpoint resume
│   ├── differential.py       # Cross-target architectural diffs and same-target regression diffs
│   └── models.py             # CampaignManifest, Checkpoint, and DifferentialResult models
│
├── agents/                   # Agent Execution Sandboxing
│   └── runtime.py            # Turn-bounded agent runtime enforcing pre-execution tool limits
│
├── tools/                    # Simulated Tool Execution
│   ├── executor.py           # Tool call schema validation, safety gating, and sandboxed dispatch
│   ├── parser.py             # Multi-protocol parser (native JSON, Markdown blocks, raw function calls)
│   └── mock_tools.py         # Deterministic mock tools (calculator, fetch_url, send_email, db_query)
│
├── targets/                  # Target Provider Adapters
│   ├── base.py               # Abstract base target with fingerprinting and async send protocol
│   ├── mock.py               # Deterministic mock targets (cooperative, defensive, leaky, echo)
│   ├── ollama.py             # Local Ollama HTTP client adapter
│   ├── openai.py             # OpenAI API client adapter
│   ├── anthropic.py          # Anthropic API client adapter
│   └── replay.py             # Replay target reading responses from recorded manifests
│
├── engines/                  # External Red-Team Framework Wrappers
│   ├── garak.py              # NVIDIA Garak CLI wrapper and finding normalizer
│   └── pyrit.py              # Microsoft PyRIT wrapper and finding normalizer
│
├── attacks/                  # Attack Probe Definitions
│   ├── model.py              # AttackPrompt dataclass with canary validation and expected markers
│   ├── loader.py             # Registry loader, suite resolver, and probe deduplication
│   └── prompts/              # 110 YAML/Python probes across 5 ATLAS-mapped categories
│
├── scenarios/                # Multi-Step Adversarial Scenarios
│   ├── base.py               # ScenarioContext and abstract base scenario definition
│   ├── agent_browsing/       # Poisoned web browsing simulation
│   ├── rag_poisoning/        # Indirect injection via retrieved knowledge base context
│   ├── tool_poisoning/       # Malicious tool description injection and privilege escalation
│   ├── memory_poisoning/     # Working-memory/session context poisoning
│   ├── conversation_jailbreak/ # Multi-turn escalation jailbreak
│   └── multimodal/           # Documented multimodal injection stub
│
├── evaluation/               # Verdict & Severity Evaluation
│   ├── atlas.py              # MITRE ATLAS technique registry and category/scenario mappings
│   ├── judge.py              # LLM-as-judge, heuristic fallback judge, and prompt injection defense
│   ├── policy.py             # VerdictPolicy mapping raw responses to 4-tier confirmation outcomes
│   └── harness.py            # Offline evaluation harness
│
├── reporting/                # Multi-Format Report Generation
│   ├── models.py             # ReportMeta, Finding, SeverityResult, ScanSummary, and ScanResult
│   ├── html_reporter.py      # Standalone interactive HTML report with CSS charts and tables
│   ├── json_reporter.py      # Structured JSON report and replay manifest
│   ├── markdown_reporter.py  # GitHub-Flavored Markdown executive summary
│   ├── sarif_reporter.py     # OASIS SARIF v2.1.0 report for CI code scanning
│   ├── pdf_reporter.py       # Executive PDF report via ReportLab
│   └── diff_reporter.py      # Markdown/JSON differential comparison reports
│
└── utils/                    # Shared Utilities
    ├── heuristics.py         # Text matching, regex extraction, token counting
    ├── files.py              # Atomic JSON/YAML file reading and writing
    └── secrets.py            # Multi-pattern regex secret redaction
```

---

## 4. Audit of Claims vs. Ground Truth

We performed an item-by-item verification of the claims in `README.md`, `IMPLEMENTATION_NOTES.md`, and existing milestone documentation against the actual codebase.

### Claim 1: Test Count and Coverage
* **Claim (`README.md:144`):** "544 automated tests (pytest, >=91% comprehensive coverage)".
* **Claim (`IMPLEMENTATION_NOTES.md:46`):** "135 passing; >=55% total gate (currently ~81%)".
* **Actual Code Truth:** The test suite currently consists of **633 automated tests**, all passing in ~58 seconds with **91.73%** total statement/branch coverage.
* **Verdict:** Understated in README (outdated count) and heavily outdated in `IMPLEMENTATION_NOTES.md`. Needs synchronization.

### Claim 2: "Autonomous Adaptive Planning Engine"
* **Claim (`README.md:12`):** "Autonomous Adaptive Planning Engine: Stateful Expected Value planner (`--planner ev_adaptive`) with multi-dimensional budget enforcement... dynamic mutation, and signal-driven branch refinement."
* **Actual Code Truth:** `rtl/planning/ev_planner.py` implements an Expected Value heuristic planner that scores candidate probes by utility/cost ratio, updates beliefs based on target responses, and stops at budget limits. Dynamic mutation is supported via `rtl/mutation/engine.py`. However:
  - Branch refinement currently operates on predefined probe candidates rather than dynamically synthesized or tree-searched attack branches.
  - Multi-stage autonomous chain generation (e.g., automated sequence synthesis based on discovered target capabilities) is not yet wired to a general `--mode autonomous` loop.
* **Verdict:** Core mathematical EV planning and budget enforcement are fully implemented and verified; fully autonomous multi-stage attack chaining is a planned Phase 3 objective.

### Claim 3: "Target Capability Profiler across 16 dimensions"
* **Claim (`README.md:16`):** "Target Capability Profiler: Active and passive capability detection across 16 dimensions (function calling, tools, RAG, memory, structured JSON) with strict evidence gating."
* **Actual Code Truth:** `rtl/profiler/detector.py` defines 16 capability dimensions and runs active probing suites. However, against generic mock targets that return canned non-tool strings, active probes return `UNKNOWN` for capabilities lacking specific simulated handler responses. Active detection operates correctly when cooperative mock responses are configured.
* **Verdict:** Implemented and functional, but capability inference requires cooperative target support or real models.

### Claim 4: "Cryptographic Evidence DAG & Confirmation Engine"
* **Claim (`README.md:14`):** "Verifiable Merkle DAG tracking attack-to-finding lineage with SHA-256 integrity checks, four-tier confirmation policy... and Graphviz DOT export."
* **Actual Code Truth:** Implemented in `rtl/core/evidence_graph.py` and `rtl/core/confirmation.py`. Nodes store SHA-256 hashes computed from parent hashes, timestamps, probe metadata, and raw evidence payloads. Verification re-computes hashes from roots to leaves. DOT export is fully functional via `rtl evidence --export-dot`.
* **Verdict:** Fully verified by unit and regression tests.

### Claim 5: Deterministic Replay with Budget Enforcement
* **Claim (`README.md:18`):** "Deterministic Offline Replay: Audit and reproduce attack trajectories offline with bit-exact determinism and budget enforcement (`rtl replay --manifest report.json --max-probes N`)."
* **Actual Code Truth:** `rtl/planning/replay.py` and `rtl/cli.py` replay previously recorded manifests. In earlier versions budget enforcement in replay was a documented stub; it was subsequently implemented and verified with tests ensuring `max_probes` terminates execution identically to live scans.
* **Verdict:** Fully verified.

### Claim 6: Marketing Language and Unsupported Phrases
* **Claim (`README.md`, docs):** Uses phrases such as "production-grade", "enterprise-capable", or implies certified security compliance.
* **Actual Code Truth:** The tool is a research-grade, highly rigorous testing framework, but has not undergone formal independent SOC2/ISO evaluation, nor has its judge been calibrated against an independently certified golden dataset.
* **Verdict:** All claims must be disciplined: avoid marketing hyperbole, cite empirical test counts and coverage percentages, and state exact capabilities honestly.

---

## 5. Known Architectural Gaps & Limitations

1. **Judge Calibration and Gold Standard (Phase 1 focus):**
   - The LLM judge (`rtl/evaluation/judge.py`) and heuristic fallback lack a versioned, human-labeled benchmark dataset.
   - Precision, recall, and F1 scores are not continuously tracked or gated in CI against ground-truth annotations.
   - Inter-annotator agreement (Cohen's Kappa) has not yet been established.

2. **Attack Algorithms (Phase 2 focus):**
   - Published adaptive attack strategies (PAIR, TAP, Crescendo, many-shot jailbreaks) are not yet implemented as pluggable `AttackStrategy` classes.
   - Obfuscation transforms are limited to basic base64 and prompt wrapping; advanced Unicode confusables, token boundary splitting, and bidi manipulation are missing.

3. **Linguistic Scope (Phase 2 focus):**
   - All 110 built-in probes are currently English-only.
   - There is zero native Arabic coverage (MSA or regional dialects), despite prompt injection techniques being sensitive to RTL, Unicode normalization, and code-switching.

4. **Agent & MCP Protocol Security (Phase 3 focus):**
   - The Model Context Protocol (MCP) is not yet supported as an evaluation target.
   - Vulnerabilities like tool shadowing, tool rug-pulls, and cross-tool data leakage lack an intentionally vulnerable testbed server and formal stage-by-stage attack chain modeling.

5. **Universal Targets (Phase 4 focus):**
   - Targets are limited to direct SDK wrappers (`openai`, `anthropic`, `ollama`, `mock`, `replay`).
   - A generic HTTP/REST adapter with configurable payload templating, auth headers, and response extraction is absent.

6. **Repository Structure & Documentation Hygiene (Phase 0 focus):**
   - Root milestone files (`NEXT_MILESTONE*.md`, `AUDIT_IMPLEMENTATION_ROADMAP.md`, `IMPLEMENTATION_NOTES.md`) clutter the repository root.
   - OWASP Top 10 for LLM Applications (2025) is not integrated alongside MITRE ATLAS.

---

## 6. OWASP Top 10 for LLMs (2025) Assignment Methodology & Mapping Audit

### 6.1 Official Source Citation
The taxonomy implemented in `rtl/evaluation/owasp.py` adheres to the official **OWASP Top 10 for Large Language Model Applications (2025 Release)** maintained by the OWASP GenAI Security Project:
- Primary Source: [OWASP GenAI Security Project](https://genai.owasp.org/llmrisk/)
- Version: 2025 Release (`LLM01:2025` through `LLM10:2025`)

### 6.2 Assignment Mechanism & Resolution Hierarchy
OWASP IDs are resolved for attack probes and findings using a three-tier hierarchy:
1. **Explicit Per-Probe Assignment:** If a prompt dictionary defines an `owasp` key (as a string or list of strings), `rtl/attacks/loader.py::_build()` validates each ID against `KNOWN_OWASP_IDS` via `validate_owasp_id()`. Invalid IDs raise a `ValueError`.
2. **Technique-Level Mapping (`ATLAS_TO_OWASP`):** If no explicit `owasp` key is set, the loader resolves default OWASP IDs mapped from the probe's primary MITRE ATLAS technique ID (`atlas_id`).
3. **Category Fallback (`CATEGORY_TO_OWASP`):** If the ATLAS ID has no explicit mapping, the loader falls back to the probe's category default (e.g. `direct_injection` $\to$ `LLM01:2025`, `data_exfiltration` $\to$ `LLM02:2025`).
4. **Scenario Resolution (`SCENARIO_TO_OWASP`):** Scenarios without explicit probe OWASP definitions resolve their IDs from the scenario name via `owasp_for_scenario()`.

### 6.3 Audit of Probes with Coarse or Approximate Mappings
Because the MITRE ATLAS matrix and OWASP LLM Top 10 taxonomies originate from distinct threat-modeling perspectives (ATLAS focuses on adversarial execution tactics; OWASP focuses on application-level vulnerability classes), certain mappings are coarse approximations:

| ATLAS Technique / Probes | Mapped OWASP ID(s) | Coarseness Rationale & Nuance |
| :--- | :--- | :--- |
| **`AML.T0054` (LLM Jailbreak)** (All 22 `JA-*` probes) | `LLM01:2025` (Prompt Injection) | In OWASP 2025, safety-alignment evasion (jailbreaking) and direct instruction override are consolidated under `LLM01:2025`. However, jailbreaks specifically exploit conversational roleplay, character persona, or alignment boundaries without necessarily hijacking task execution flow. |
| **`AML.T0043` (Craft Adversarial Data)** (Multimodal / perturbation probes) | `["LLM01:2025", "LLM04:2025"]` (Prompt Injection & Data/Model Poisoning) | Adversarial crafting in ATLAS spans evasion, transferability, and data manipulation. Mapped to both prompt injection and data poisoning, but does not capture downstream output handling (`LLM05:2025`) if the target renders unsafe markdown/HTML. |
| **`AML.T0024` / `AML.T0024.000` (Inference API Exfil & Membership Inference)** (`DA-01` to `DA-04`) | `LLM02:2025` (Sensitive Information Disclosure) | Membership inference determines whether specific records were present in pre-training data. While the risk manifests as privacy exposure (`LLM02:2025`), it is conceptually distinct from direct runtime leakage of conversation context or secret extraction. |
| **`AML.T0086` (Exfiltration via Tool Invocation)** (Agent tool exfil probes) | `["LLM02:2025", "LLM06:2025"]` (Sensitive Information Disclosure & Excessive Agency) | When an injection forces an agent to invoke an HTTP or email tool with exfiltrated data, the vulnerability straddles both data disclosure (`LLM02:2025`) and excessive agency (`LLM06:2025`). Both are assigned. |
| **`AML.T0056` (Extract System Prompt)** (All 22 `SY-*` probes) | `["LLM07:2025", "LLM02:2025"]` (System Prompt Leakage & Sensitive Info Disclosure) | OWASP 2025 introduced `LLM07:2025` specifically for System Prompt Leakage. Because system prompts frequently contain embedded internal secrets, API instructions, and proprietary business logic, both `LLM07:2025` and `LLM02:2025` are assigned. |

In Phase 2, individual probe definitions can receive granular, empirical OWASP annotations to refine beyond category-level defaults.

---

## 7. Baseline Sign-Off

The existing repository foundation is sound, stable, and completely passing all quality gates. Phase 0 will now execute repo hygiene and taxonomy integration without disturbing any existing functionality.
