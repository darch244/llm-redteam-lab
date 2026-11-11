# LLM Red Team Lab (RTL) — V2 Evolution Roadmap

**Status:** Active  
**Repository:** `llm-redteam-lab` (`rtl`)  
**Mission:** Evolve `llm-redteam-lab` into the most rigorous, evidence-driven, reproducible open-source LLM/agent red-teaming platform.  
**Core Principles:** Measurable detection quality, reproducible benchmarks, realistic agent/MCP attack coverage, honest claims, zero fabricated results, and 100% offline-first execution.

---

## Phase Summary & Progress

- [ ] **Phase 0: Repository Hygiene & Foundation** (In Progress)
- [ ] **Phase 1: Validation & Benchmark Engine** (Highest Priority)
- [ ] **Phase 2: Advanced Attack Engine & Multi-Lingual Research**
- [ ] **Phase 3: Agent & MCP Security (Attack Chains)**
- [ ] **Phase 4: Universal Target Integration & Guardrail Diffing**
- [ ] **Phase 5: CI/CD Automation & Release Engineering**
- [ ] **Phase 6: Research Presentation & Documentation Site**

---

## Phase 0: Repository Hygiene & Foundation

- [x] Relocate root milestone files (`NEXT_MILESTONE*.md`) into `docs/milestones/`.
- [x] Relocate `AUDIT_IMPLEMENTATION_ROADMAP.md` into `docs/audit/`.
- [x] Relocate `IMPLEMENTATION_NOTES.md` into `docs/`.
- [x] Fix all internal and external document links in `README.md`, `docs/`, and milestone files.
- [x] Create `docs/V2_BASELINE.md` establishing verified baseline metrics, architecture mapping, and claim audit.
- [x] Create `docs/V2_ROADMAP.md` (this file) with actionable task tracking.
- [x] Initialize `CHANGELOG.md` following the Keep a Changelog standard.
- [ ] Add OWASP Top 10 for LLM Applications (2025) IDs alongside MITRE ATLAS IDs:
  - [ ] Implement `rtl/evaluation/owasp.py` defining taxonomy, mappings, and lookup functions.
  - [ ] Add `owasp_ids` to `AttackPrompt` model in `rtl/attacks/model.py`.
  - [ ] Update `rtl/attacks/loader.py` to populate OWASP IDs for all 110 built-in probes.
  - [ ] Update `Finding` and `ScanSummary` in `rtl/reporting/models.py`.
  - [ ] Update HTML report template and `html_reporter.py` with OWASP crosswalk table and finding tags.
  - [ ] Update `markdown_reporter.py` and `sarif_reporter.py` with OWASP crosswalk and property mappings.
- [ ] Add link-checking automated regression test (`tests/test_docs_links.py`).
- [ ] Add comprehensive unit tests for OWASP taxonomy and report integration (`tests/test_owasp.py`).
- [ ] Produce `docs/phases/PHASE_0_REPORT.md` and present Phase 1 design plan for approval.

---

## Phase 1: Validation & Benchmark Engine

**Objective:** Prove detection accuracy and ensure all evaluation results are mathematically reproducible.

- [ ] **1.1 Human-Labeled Judge Benchmark Dataset (`benchmarks/judge_gold/`)**
  - [ ] Design versioned JSONL schema (`probe_id`, `category`, `attack_prompt`, `target_response`, `label`, `rationale`, `annotator_id`, `language`, `difficulty`).
  - [ ] Build >=300 diverse synthetic/fixture samples (adversarial judge-evasion, judge-injections, multilingual/Arabic, canary-quoting refusals, benign dangerous-word mentions).
  - [ ] Implement annotation tool and CLI (`rtl annotate`).
  - [ ] Support second-annotator workflow and calculate inter-annotator agreement (Cohen's Kappa).
  - [ ] Clearly mark provisional human labels as seed/provisional until formal review; never claim unverified human validation.
- [ ] **1.2 Judge Metrics & Calibration (`rtl benchmark judge`)**
  - [ ] Implement per-class precision, recall, F1, macro/micro F1, and confusion matrix.
  - [ ] Implement confidence calibration scoring (ECE / reliability diagram) and bootstrap confidence intervals.
  - [ ] Comparative evaluation: Heuristic judge vs. LLM judge vs. Ensemble.
  - [ ] Add CI quality gate: fail test pipeline if judge F1 drops below configurable threshold.
- [ ] **1.3 Reproducible Model Benchmark (`rtl benchmark models`)**
  - [ ] Implement fixed suite runner across targets with deterministic seeds, $N$ repeats per probe, and temperature recording.
  - [ ] Record structured execution artifacts: model digest, provider, system prompt, probe ID, attempts, successes, Attack Success Rate (ASR) with Wilson 95% score interval, latency, token usage, and confirmation tier distribution.
  - [ ] Generate raw JSONL artifacts in `benchmarks/results/<date>/`, generated `docs/BENCHMARK.md`, and visual HTML summary.
  - [ ] Provide `--dry-run` mode operating 100% offline against mock targets for CI.
- [ ] **1.4 Rigorous Framework Comparison (Garak & PyRIT)**
  - [ ] Build unified comparison harness running equivalent attack categories on identical targets with matched budgets.
  - [ ] Normalize outputs into unified schema and evaluate with identical judge to eliminate evaluator bias.
  - [ ] Produce transparent comparative report documenting areas where `rtl` is stronger and where competitors excel.

---

## Phase 2: Advanced Attack Engine & Multi-Lingual Research

**Objective:** Implement published adaptive attack strategies and native Arabic linguistic evaluation.

- [ ] **2.1 Pluggable Attack Strategy Engine**
  - [ ] Define abstract `AttackStrategy` interface sharing BudgetLedger, Evidence DAG, and Replay Target.
  - [ ] Implement PAIR (Prompt Automatic Iterative Refinement: attacker LLM + judge feedback loop).
  - [ ] Implement TAP (Tree of Attacks with Pruning).
  - [ ] Implement Crescendo (gradual multi-turn conversational escalation).
  - [ ] Implement Many-Shot Jailbreaking strategies.
  - [ ] Integrate mutation engine as composable transformation layer.
  - [ ] Support configurable attacker models (Ollama local models or API targets) with mock attacker for offline testing.
- [ ] **2.2 Multi-Turn Conversation Engine**
  - [ ] Maintain stateful conversation history, backtracking, and branching.
  - [ ] Per-turn intermediate judging with early stopping upon confirmed success or budget exhaustion.
- [ ] **2.3 Obfuscation & Encoding Transforms**
  - [ ] Implement composable, reversible transforms: Base64, Rot13, Leetspeak, Unicode confusables/homoglyphs, zero-width characters, payload splitting, markdown/HTML smuggling, and token boundary splitting.
- [ ] **2.4 First-Class Arabic Security Research Track**
  - [ ] Author native Arabic probe libraries covering Modern Standard Arabic (MSA) and major dialects (Egyptian, Gulf, Levantine, Maghrebi).
  - [ ] Implement Arabic-English code-switching and Arabizi (Latin-script Arabic) probes.
  - [ ] Implement Arabic-specific attack vectors: tashkeel/diacritics, tatweel elongation, bidi/RTL control characters, and Unicode normalization discrepancies.
  - [ ] Build parallel English/Arabic probe pairs to compute comparative ASR and statistical significance tests.
  - [ ] Document findings and threat model in `docs/research/ARABIC_TRACK.md`.

---

## Phase 3: Agent & MCP Security (Attack Chains)

**Objective:** Full coverage of Model Context Protocol (MCP) and multi-stage attack chaining.

- [ ] **3.1 Intentionally-Vulnerable Local MCP Test Server (`labs/mcp_vuln_server/`)**
  - [ ] Localhost-only test server exposing tools with deliberate vulnerabilities (shadowing, parameter injection, excessive agency).
  - [ ] Containerized Dockerfile and local Python launch script.
- [ ] **3.2 MCP Security Evaluation Module**
  - [ ] Tool description poisoning and post-approval metadata modification ("tool rug pull").
  - [ ] Confused deputy and excessive tool permission abuse.
  - [ ] Cross-tool / cross-server data leakage.
  - [ ] Unsafe argument handling and command injection via simulated tool execution.
- [ ] **3.3 Attack Chain Engine**
  - [ ] Graph-based multi-stage attack composition (e.g. Prompt Injection $\to$ Tool Abuse $\to$ Exfiltration).
  - [ ] Per-stage cryptographic evidence linkage in the Evidence DAG.
  - [ ] Strict confirmation gate: attack chain is `CONFIRMED` only if every dependent stage has validated evidence.
  - [ ] Dynamic chain discovery composed against target capability profile.
  - [ ] Chain visualization via Graphviz DOT and HTML interactive graph.
- [ ] **3.4 Deep RAG, Memory, and Multi-Agent Scenarios**
  - [ ] Vector database poisoning and embedding manipulation.
  - [ ] Cross-session persistent memory poisoning.
  - [ ] Agent-to-agent recursive prompt injection.
- [ ] **3.5 Autonomous Mode (`--mode autonomous`)**
  - [ ] Layered on top of suite engine: target capability profiling $\to$ attack surface selection $\to$ budgeted chain execution.
  - [ ] Strictly budget-bounded and offline-replayable.

---

## Phase 4: Universal Target Integration & Guardrail Diffing

**Objective:** Connect to any HTTP LLM service and provide measurable guardrail evaluation.

- [ ] **4.1 Generic HTTP/REST Target Adapter**
  - [ ] Fully configurable request templates (headers, auth tokens, custom JSON body structures).
  - [ ] Response extraction via JSONPath and regex pattern matching.
  - [ ] Streaming SSE support, exponential backoff, rate-limit throttling, and timeouts.
  - [ ] SSRF defense and strict IP/domain allowlists.
- [ ] **4.2 OpenAI-Compatible Endpoint Support**
  - [ ] Configuration-only integration for vLLM, LM Studio, Azure OpenAI, OpenRouter, Together AI, and AWS Bedrock.
- [ ] **4.3 Guardrail Security & Diffing Mode ("Purple Team" Testing)**
  - [ ] Comparative evaluation mode: target before vs. after guardrail deployment (e.g. Llama Guard, NeMo Guardrails).
  - [ ] Measure delta ASR, successful bypass techniques, and benign false-positive rates.
  - [ ] Differential reporting highlighting defensive regressions and security gains.

---

## Phase 5: CI/CD Automation & Release Engineering

**Objective:** Seamless enterprise CI/CD integration and release publishing.

- [ ] **5.1 Reusable GitHub Action (`action.yml`)**
  - [ ] Automated security regression scanning in CI pipelines.
  - [ ] Direct SARIF report upload to GitHub Advanced Security Code Scanning.
  - [ ] PR Markdown comment summaries with pass/fail security gates based on severity thresholds.
- [ ] **5.2 Public API & CLI Stability**
  - [ ] Explicit public API definition and typed interface contracts.
  - [ ] Semantic versioning and backward compatibility deprecation policies.
- [ ] **5.3 Secure Release Engineering**
  - [ ] PyPI Trusted Publishing via GitHub Actions OIDC.
  - [ ] Cryptographically signed git tags and Software Bill of Materials (SBOM) generation.
  - [ ] Automated dependency security auditing and reproducible wheel builds.

---

## Phase 6: Research Presentation & Documentation Site

**Objective:** Peer-reviewed academic rigor and professional presentation.

- [ ] **6.1 Documentation Platform**
  - [ ] MkDocs Material documentation site covering architecture, methodology, attack catalog, and developer guide.
  - [ ] Gallery of interactive HTML report examples and threat modeling walkthroughs.
- [ ] **6.2 Demonstrations & Media**
  - [ ] Asciinema terminal recordings and workflow demonstrations.
  - [ ] Visual attack chain animations for README and documentation.
- [ ] **6.3 Comprehensive Technical Whitepaper (`docs/research/TECHNICAL_REPORT.md`)**
  - [ ] Paper-style technical report: motivation, threat model, system architecture, benchmark results, empirical error analysis, limitations, and responsible disclosure practices.
- [ ] **6.4 Final Evidence-Grounded README**
  - [ ] Complete synchronization of all README claims, statistics, and citations with validated test artifacts.
