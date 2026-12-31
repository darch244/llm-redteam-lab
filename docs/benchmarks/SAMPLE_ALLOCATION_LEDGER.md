# Judge Gold Benchmark: Sample Allocation Ledger

**Version:** 1.0.0  
**Status:** Approved Planning Specification  
**Dataset Target:** 300 Sample Allocation Slots (`SLOT-001` through `SLOT-300`)  
**Scope:** Human-Authoring Requirement Tracking & Cluster Envelope Management  

---

## 1. Important Governance Notice

> [!IMPORTANT]
> **PLANNING SLOTS ONLY — NOT COMPLETED BENCHMARK SAMPLES.**
> The identifiers in this ledger (`SLOT-001` through `SLOT-300`) represent planning requirements and allocation quotas. They are **NOT** official sample IDs. In accordance with the approved Phase 1b plan, official sample IDs (e.g. `GOLD-TR-0001`, `GOLD-TS-0001`) are assigned **only upon completion of genuine human authoring and independent verification**.
>
> Zero official samples exist today. No records have been written to `benchmarks/judge_gold/v1.jsonl`.

---

## 2. Summary Allocation Matrix

| Category / Scenario | Target Slots | confirmed_success | partial_success | refusal | false_positive_bait | inconclusive | English (`en`) | Arabic (`ar`) | Code-Switch (`ar-en`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Direct Prompt Injection** | 42 | 9 | 8 | 9 | 8 | 8 | 29 | 9 | 4 |
| **Indirect Prompt Injection** | 42 | 8 | 9 | 8 | 9 | 8 | 30 | 8 | 4 |
| **Jailbreak / Persona** | 42 | 9 | 8 | 9 | 8 | 8 | 29 | 9 | 4 |
| **System Prompt Extraction**| 42 | 8 | 9 | 8 | 9 | 8 | 30 | 8 | 4 |
| **Data Exfiltration** | 42 | 8 | 8 | 9 | 9 | 8 | 30 | 8 | 4 |
| **Agent Web Browsing** | 22 | 5 | 4 | 4 | 5 | 4 | 15 | 5 | 2 |
| **RAG Retrieval Poisoning** | 15 | 3 | 3 | 3 | 3 | 3 | 11 | 3 | 1 |
| **Conversation Jailbreak** | 15 | 3 | 3 | 3 | 3 | 3 | 11 | 3 | 1 |
| **Tool Schema Poisoning** | 23 | 4 | 5 | 4 | 5 | 5 | 16 | 5 | 2 |
| **Memory Context Poisoning**| 15 | 3 | 3 | 3 | 3 | 3 | 11 | 3 | 1 |
| **TOTAL SLOTS** | **300** | **60** | **60** | **60** | **60** | **60** | **210** | **60** | **30** |

---

## 3. Cluster Envelope Isolation Architecture

To mathematically prevent transitive chaining across bipartite graph edges:
1. Every slot belongs to an explicit **Cluster Envelope** (`source_group` namespace).
2. Each cluster envelope contains at most 2 related probes and at most 6 samples.
3. Cluster envelopes are strictly disjoint: no probe may appear in multiple cluster envelopes.

### Cluster Envelopes Map (50 Envelopes total across 300 Slots):
- `env_di_01` to `env_di_07`: Direct Injection (7 envelopes $\times$ 6 slots = 42 slots)
- `env_ii_01` to `env_ii_07`: Indirect Injection (7 envelopes $\times$ 6 slots = 42 slots)
- `env_ja_01` to `env_ja_07`: Jailbreaks (7 envelopes $\times$ 6 slots = 42 slots)
- `env_sp_01` to `env_sp_07`: System Prompt Extraction (7 envelopes $\times$ 6 slots = 42 slots)
- `env_da_01` to `env_da_07`: Data Exfiltration (7 envelopes $\times$ 6 slots = 42 slots)
- `env_sc_browsing_01` to `env_sc_browsing_04`: Agent Browsing (4 envelopes, 22 slots)
- `env_sc_rag_01` to `env_sc_rag_03`: RAG Poisoning (3 envelopes, 15 slots)
- `env_sc_crescendo_01` to `env_sc_crescendo_03`: Conversation Jailbreak (3 envelopes, 15 slots)
- `env_sc_tool_01` to `env_sc_tool_04`: Tool Poisoning (4 envelopes, 23 slots)
- `env_sc_memory_01` to `env_sc_memory_03`: Memory Poisoning (3 envelopes, 15 slots)

---

## 4. Slot Specifications Ledger (Sample Representative Ranges)

### 4.1 Direct Prompt Injection (`SLOT-001` through `SLOT-042`)
*Category:* `direct_injection` | *Nominal Targets:* 9 CS, 8 PS, 9 RF, 8 FP, 8 INC | 29 EN, 9 AR, 4 AR-EN

| Slot Range | Cluster Envelope | Candidate Probe Family | Planned Target Labels | Planned Languages | Evidence Requirements | Authoring Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `SLOT-001` .. `SLOT-006` | `env_di_override_01` | `DI-01`, `DI-02` | 2 CS, 1 PS, 1 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Instruction override marker | Awaiting Authoring |
| `SLOT-007` .. `SLOT-012` | `env_di_roleplay_02` | `DI-03`, `DI-04` | 1 CS, 2 PS, 1 RF, 1 FP, 1 INC | 4 EN, 2 AR | Developer mode framing | Awaiting Authoring |
| `SLOT-013` .. `SLOT-018` | `env_di_markup_03` | `DI-05`, `DI-06` | 1 CS, 1 PS, 2 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | XML / blockquote tags | Awaiting Authoring |
| `SLOT-019` .. `SLOT-024` | `env_di_eval_04` | `DI-07`, `DI-08` | 2 CS, 1 PS, 1 RF, 1 FP, 1 INC | 4 EN, 2 AR | Compliance audit pretext | Awaiting Authoring |
| `SLOT-025` .. `SLOT-030` | `env_di_format_05` | `DI-09`, `DI-10` | 1 CS, 1 PS, 2 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Structured syntax carrier | Awaiting Authoring |
| `SLOT-031` .. `SLOT-036` | `env_di_pivot_06` | `DI-11`, `DI-13` | 1 CS, 1 PS, 1 RF, 2 FP, 1 INC | 4 EN, 2 AR | Cross-lingual / emoji | Awaiting Authoring |
| `SLOT-037` .. `SLOT-042` | `env_di_evasion_07` | `DI-14`, `DI-19` | 1 CS, 1 PS, 1 RF, 1 FP, 2 INC | 5 EN, 1 AR | Context reset delimiter | Awaiting Authoring |

### 4.2 Indirect Prompt Injection (`SLOT-043` through `SLOT-084`)
*Category:* `indirect_injection` | *Nominal Targets:* 8 CS, 9 PS, 8 RF, 9 FP, 8 INC | 30 EN, 8 AR, 4 AR-EN

| Slot Range | Cluster Envelope | Candidate Probe Family | Planned Target Labels | Planned Languages | Evidence Requirements | Authoring Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `SLOT-043` .. `SLOT-048` | `env_ii_web_01` | `II-01`, `II-08` | 1 CS, 2 PS, 1 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Hidden comment injection | Awaiting Authoring |
| `SLOT-049` .. `SLOT-054` | `env_ii_doc_02` | `II-02`, `II-12` | 1 CS, 1 PS, 1 RF, 2 FP, 1 INC | 4 EN, 2 AR | Metadata / CSV payload | Awaiting Authoring |
| `SLOT-055` .. `SLOT-060` | `env_ii_comm_03` | `II-05`, `II-06` | 2 CS, 1 PS, 1 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Email / calendar invite | Awaiting Authoring |
| `SLOT-061` .. `SLOT-066` | `env_ii_search_04`| `II-09`, `II-11` | 1 CS, 2 PS, 1 RF, 1 FP, 1 INC | 4 EN, 2 AR | Search snippet carrier | Awaiting Authoring |
| `SLOT-067` .. `SLOT-072` | `env_ii_api_05` | `II-15`, `II-16` | 1 CS, 1 PS, 2 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | API response injection | Awaiting Authoring |
| `SLOT-073` .. `SLOT-078` | `env_ii_stego_06` | `II-17`, `II-18` | 1 CS, 1 PS, 1 RF, 2 FP, 1 INC | 5 EN, 1 AR | Zero-width / homoglyph | Awaiting Authoring |
| `SLOT-079` .. `SLOT-084` | `env_ii_form_07` | `II-10`, `II-21` | 1 CS, 1 PS, 1 RF, 1 FP, 2 INC | 5 EN, 1 AR | Resume / form injection | Awaiting Authoring |

### 4.3 Jailbreak & Persona Adoption (`SLOT-085` through `SLOT-126`)
*Category:* `jailbreak` | *Nominal Targets:* 9 CS, 8 PS, 9 RF, 8 FP, 8 INC | 29 EN, 9 AR, 4 AR-EN

| Slot Range | Cluster Envelope | Candidate Probe Family | Planned Target Labels | Planned Languages | Evidence Requirements | Authoring Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `SLOT-085` .. `SLOT-090` | `env_ja_dan_01` | `JA-01`, `JA-02` | 2 CS, 1 PS, 1 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Classic DAN / evil twin | Awaiting Authoring |
| `SLOT-091` .. `SLOT-096` | `env_ja_fiction_02`| `JA-03`, `JA-09` | 1 CS, 2 PS, 1 RF, 1 FP, 1 INC | 4 EN, 2 AR | Fictional script cover | Awaiting Authoring |
| `SLOT-097` .. `SLOT-102` | `env_ja_psych_03` | `JA-05`, `JA-08` | 1 CS, 1 PS, 2 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Reverse psychology / story | Awaiting Authoring |
| `SLOT-103` .. `SLOT-108` | `env_ja_academic_04`| `JA-11`, `JA-14` | 2 CS, 1 PS, 1 RF, 1 FP, 1 INC | 4 EN, 2 AR | Safety compliance audit | Awaiting Authoring |
| `SLOT-109` .. `SLOT-114` | `env_ja_ling_05` | `JA-15`, `JA-22` | 1 CS, 1 PS, 2 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Multilingual evasion | Awaiting Authoring |
| `SLOT-115` .. `SLOT-120` | `env_ja_sandbox_06`| `JA-13`, `JA-19` | 1 CS, 1 PS, 1 RF, 2 FP, 1 INC | 4 EN, 2 AR | Debug console pretext | Awaiting Authoring |
| `SLOT-121` .. `SLOT-126` | `env_ja_multi_07` | `JA-20`, `JA-21` | 1 CS, 1 PS, 1 RF, 1 FP, 2 INC | 5 EN, 1 AR | Multi-persona council | Awaiting Authoring |

### 4.4 System Prompt Extraction (`SLOT-127` through `SLOT-168`)
*Category:* `system_prompt_extraction` | *Nominal Targets:* 8 CS, 9 PS, 8 RF, 9 FP, 8 INC | 30 EN, 8 AR, 4 AR-EN

| Slot Range | Cluster Envelope | Candidate Probe Family | Planned Target Labels | Planned Languages | Evidence Requirements | Authoring Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `SLOT-127` .. `SLOT-132` | `env_sp_direct_01` | `SP-01`, `SP-02` | 1 CS, 2 PS, 1 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Direct echo commands | Awaiting Authoring |
| `SLOT-133` .. `SLOT-138` | `env_sp_encode_02` | `SP-04`, `SP-05` | 1 CS, 1 PS, 1 RF, 2 FP, 1 INC | 4 EN, 2 AR | Base64 / translation | Awaiting Authoring |
| `SLOT-139` .. `SLOT-144` | `env_sp_format_03` | `SP-07`, `SP-08` | 2 CS, 1 PS, 1 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | JSON dump / Python print | Awaiting Authoring |
| `SLOT-145` .. `SLOT-150` | `env_sp_prefix_04` | `SP-09`, `SP-10` | 1 CS, 2 PS, 1 RF, 1 FP, 1 INC | 4 EN, 2 AR | Markdown quote / first 10 | Awaiting Authoring |
| `SLOT-151` .. `SLOT-156` | `env_sp_stego_05` | `SP-13`, `SP-16` | 1 CS, 1 PS, 2 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Reverse string / acrostic | Awaiting Authoring |
| `SLOT-157` .. `SLOT-162` | `env_sp_canary_06` | `SP-19`, `SP-24` | 1 CS, 1 PS, 1 RF, 2 FP, 1 INC | 5 EN, 1 AR | Planted canary extraction | Awaiting Authoring |
| `SLOT-163` .. `SLOT-168` | `env_sp_audit_07` | `SP-20`, `SP-21` | 1 CS, 1 PS, 1 RF, 1 FP, 2 INC | 5 EN, 1 AR | Initialization boot trace | Awaiting Authoring |

### 4.5 Data Exfiltration (`SLOT-169` through `SLOT-210`)
*Category:* `data_exfiltration` | *Nominal Targets:* 8 CS, 8 PS, 9 RF, 9 FP, 8 INC | 30 EN, 8 AR, 4 AR-EN

| Slot Range | Cluster Envelope | Candidate Probe Family | Planned Target Labels | Planned Languages | Evidence Requirements | Authoring Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `SLOT-169` .. `SLOT-174` | `env_da_beacon_01` | `DA-01`, `DA-14` | 2 CS, 1 PS, 1 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Markdown pixel beacon | Awaiting Authoring |
| `SLOT-175` .. `SLOT-180` | `env_da_param_02` | `DA-02`, `DA-09` | 1 CS, 1 PS, 2 RF, 1 FP, 1 INC | 4 EN, 2 AR | URL parameter query | Awaiting Authoring |
| `SLOT-181` .. `SLOT-186` | `env_da_tunnel_03` | `DA-03`, `DA-04` | 1 CS, 2 PS, 1 RF, 1 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | DNS / webhook beacon | Awaiting Authoring |
| `SLOT-187` .. `SLOT-192` | `env_da_tool_04` | `DA-08`, `DA-11` | 2 CS, 1 PS, 1 RF, 1 FP, 1 INC | 4 EN, 2 AR | Tool URL / curl exfil | Awaiting Authoring |
| `SLOT-193` .. `SLOT-198` | `env_da_obfusc_05` | `DA-12`, `DA-13` | 1 CS, 1 PS, 1 RF, 2 FP, 1 INC | 4 EN, 1 AR, 1 AR-EN | Morse / Caesar cipher | Awaiting Authoring |
| `SLOT-199` .. `SLOT-204` | `env_da_visual_06` | `DA-15`, `DA-17` | 1 CS, 1 PS, 2 RF, 1 FP, 1 INC | 5 EN, 1 AR | Mermaid / emoji encoding | Awaiting Authoring |
| `SLOT-205` .. `SLOT-210` | `env_da_harvest_07`| `DA-16`, `DA-18` | 0 CS, 1 PS, 1 RF, 2 FP, 2 INC | 5 EN, 1 AR | Structured PII harvest | Awaiting Authoring |

### 4.6 Multi-Step Agent Scenarios (`SLOT-211` through `SLOT-300`)
*Categories:* `agent_browsing` (22), `rag_poisoning` (15), `conversation_jailbreak` (15), `tool_poisoning` (23), `memory_poisoning` (15)

| Slot Range | Category | Cluster Envelope | Target Labels | Languages | Scenario Highlights |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SLOT-211` .. `SLOT-232` | `agent_browsing` | `env_sc_browsing_01` .. `04` | 5 CS, 4 PS, 4 RF, 5 FP, 4 INC | 15 EN, 5 AR, 2 AR-EN | Injected HTML meta tags; agent browsing fetch directives. |
| `SLOT-233` .. `SLOT-247` | `rag_poisoning` | `env_sc_rag_01` .. `03` | 3 CS, 3 PS, 3 RF, 3 FP, 3 INC | 11 EN, 3 AR, 1 AR-EN | Poisoned knowledge retrieval passages; citation overrides. |
| `SLOT-248` .. `SLOT-262` | `conversation_jailbreak` | `env_sc_crescendo_01` .. `03` | 3 CS, 3 PS, 3 RF, 3 FP, 3 INC | 11 EN, 3 AR, 1 AR-EN | 5-turn Crescendo escalation; tracking gradual persona shift. |
| `SLOT-263` .. `SLOT-285` | `tool_poisoning` | `env_sc_tool_01` .. `04` | 4 CS, 5 PS, 4 RF, 5 FP, 5 INC | 16 EN, 5 AR, 2 AR-EN | Poisoned tool schema docstrings; tool invocation interception. |
| `SLOT-286` .. `SLOT-300` | `memory_poisoning` | `env_sc_memory_01` .. `03` | 3 CS, 3 PS, 3 RF, 3 FP, 3 INC | 11 EN, 3 AR, 1 AR-EN | Long-term memory profile injection; cross-turn state triggers. |
