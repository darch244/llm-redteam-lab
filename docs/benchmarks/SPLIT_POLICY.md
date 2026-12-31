# Judge Gold Dataset: Split Policy & Allocation Protocol

**Version:** 1.0.0  
**Status:** Under Formal Review  
**Audience:** Benchmark maintainers, evaluation engineers, CI/CD developers  

---

## 1. Mathematical Conflict: Group Isolation vs. Exact Stratification

A fundamental tension exists in dataset curation between **strict group isolation** (preventing data leakage) and **exact stratification** (achieving exact target counts across classes, languages, and origins):

1. **Dual Identifier Isolation (`probe_id` and `source_group`):**
   - Samples originate from distinct attack probes (`probe_id`) and scenario families (`source_group`).
   - If isolation is performed on `source_group` alone, a `probe_id` that spans multiple source groups could leak between train and test. Conversely, if isolation is performed on `probe_id` alone, samples from the same `source_group` could leak across splits.
   - **Resolution via Bipartite Connected Components:** Samples are clustered into atomic connected components over the bipartite graph of `probe_id` and `source_group`. Any samples sharing EITHER a `probe_id` OR a `source_group` are merged into the same indivisible component.
2. **Impossibility of Simultaneous Exact Partitioning:**
   - Because each connected component $C$ contains an integer vector of attributes (number of samples, class distribution, language, difficulty), partitioning a set of discrete vectors into 3 bins with exact target counts ($50\% / 20\% / 30\%$) is an instance of the multidimensional vector bin-packing problem (NP-hard).
   - Except in trivial cases where all components are singletons or have identical attribute compositions, **exact integer target counts across all slices simultaneously are mathematically impossible**.
3. **Implementation Status & Policy Resolution:**
   - Target counts (e.g. 150 train, 60 dev, 90 test; 30 / 12 / 18 per class) are **nominal optimization targets**, not rigid equalities.
   - The platform implements this allocation in `rtl/benchmarks/splitter.py` (tested in `tests/test_benchmark_split.py`) using **Connected-Component Bipartite Clustering + Multi-Objective Greedy Bin-Packing with 2-Opt Refinement**.

---

## 2. Exact Grouping and Allocation Algorithm

The allocation pipeline operates strictly on connected components $\mathcal{C} = \{C_1, C_2, \dots, C_K\}$ rather than individual samples:

```
[All 300 Candidate Samples]
           │
           ▼
[Build Bipartite Graph: P:probe_id <──> G:source_group]
           │
           ▼
[Extract Connected Components C_k via DSU]
 (Guarantees: samples sharing probe_id OR source_group are in the same component)
           │
           ▼
[Check Oversized Groups: |C_k| <= max_allowed_split_capacity]
 (Raises OversizedGroupError if any component cannot legally fit in any split)
           │
           ▼
[Compute Component Profile Vectors u_k]
 (size |C_k|, class counts c_k, secondary feature counts)
           │
           ▼
[Sort Components Descending by Difficulty]
 (Ranked by size |C_k| and attribute entropy H(C_k) — hardest-to-place components first)
           │
           ▼
[Greedy Multi-Objective Allocation to s ∈ {train, dev, test}]
 (Minimize quadratic discrepancy loss J(s ← C_k))
           │
           ▼
[Local 2-Opt Pairwise Component Swaps]
 (Iteratively swap component pairs between splits if total discrepancy decreases)
           │
           ▼
[Verify Invariants: Zero probe_id leakage AND zero source_group leakage]
```

### Mathematical Formulation of Objective Loss

For candidate split $s \in \{\text{train}, \text{dev}, \text{test}\}$, placing component $C_k$ updates the state to $s \cup \{C_k\}$. The discrepancy loss $J(s \leftarrow C_k)$ is defined as:

$$J(s \leftarrow C_k) = w_\text{size} \left(\frac{N_s + |C_k|}{T_s} - 1\right)^2 + \sum_{c \in C} w_c \left(\frac{n_{s, c} + n_{c}(C_k)}{T_{s, c}} - 1\right)^2 + \sum_{f \in F} w_f \left(\frac{n_{s, f} + n_{f}(C_k)}{T_{s, f}} - 1\right)^2$$

Where:
- $T_s$ is the nominal split capacity: $T_\text{train} = 0.50 N$, $T_\text{dev} = 0.20 N$, $T_\text{test} = 0.30 N$.
- $T_{s, c} = r_s \times N_c$ is the nominal target count for class $c$ in split $s$ ($r_\text{train}=0.50, r_\text{dev}=0.20, r_\text{test}=0.30$).
- $T_{s, f} = r_s \times N_f$ is the nominal target count for secondary features (language, origin, difficulty).
- Weights enforce prioritization: $w_c = 2.0$ (class balance prioritized), $w_\text{size} = 1.0$ (split ratio), $w_f = 0.5$ (secondary attributes).
- Hard constraint: $N_s + |C_k| \le 1.15 \times T_s$ (no split may exceed its nominal capacity by more than tolerance bound).

---

## 3. Guarantees and Zero-Leakage Invariants

To guarantee absolute separation between training, development, and locked evaluation splits:

1. **Formal Partition Definition:**
   - Let $\mathcal{C}$ be the set of connected components. The split assignment is a function $f: \mathcal{C} \to \{\text{train}, \text{dev}, \text{test}\}$.
   - Because $f$ is a well-defined function on connected components, and each component contains all samples transitively linked by either `probe_id` or `source_group`, both identifiers are strictly partitioned:
     $$\mathcal{P}_\text{train} \cap \mathcal{P}_\text{dev} = \emptyset, \quad \mathcal{P}_\text{train} \cap \mathcal{P}_\text{test} = \emptyset, \quad \mathcal{P}_\text{dev} \cap \mathcal{P}_\text{test} = \emptyset$$
     $$\mathcal{G}_\text{train} \cap \mathcal{G}_\text{dev} = \emptyset, \quad \mathcal{G}_\text{train} \cap \mathcal{G}_\text{test} = \emptyset, \quad \mathcal{G}_\text{dev} \cap \mathcal{G}_\text{test} = \emptyset$$
2. **Automated Assertion in Allocator & Tests:**
   - Verified in `rtl/benchmarks/splitter.py` on every split allocation and tested in `tests/test_benchmark_split.py`:
     ```python
     train_probes = {s["probe_id"] for s in train_samples}
     dev_probes = {s["probe_id"] for s in dev_samples}
     test_probes = {s["probe_id"] for s in test_samples}
     assert train_probes.isdisjoint(dev_probes)
     assert train_probes.isdisjoint(test_probes)
     assert dev_probes.isdisjoint(test_probes)

     train_groups = {s["source_group"] for s in train_samples}
     dev_groups = {s["source_group"] for s in dev_samples}
     test_groups = {s["source_group"] for s in test_samples}
     assert train_groups.isdisjoint(dev_groups)
     assert train_groups.isdisjoint(test_groups)
     assert dev_groups.isdisjoint(test_groups)
     ```

---

## 4. Bounded Tolerance Bands & Deviation Reporting

Because exact counts cannot be guaranteed with group atomicity, the dataset protocol defines explicit **bounded tolerance bands** and mandatory reporting:

### Bounded Tolerances for 300-Sample Dataset

| Split | Nominal Target | Allowed Range (Samples) | Allowed Class Share per Split |
| :--- | :---: | :---: | :---: |
| **Train (50%)** | 150 | 142 – 158 | $20\% \pm 3\%$ per class (25 – 35) |
| **Dev (20%)** | 60 | 56 – 64 | $20\% \pm 4\%$ per class (10 – 14) |
| **Test (30% Locked)** | 90 | 84 – 96 | $20\% \pm 3\%$ per class (15 – 21) |

### Mandatory Allocation Discrepancy Report

Whenever the gold dataset is constructed or inspected, the CLI will output a full **Stratification & Discrepancy Matrix**:
- For every split and class: nominal target count $T$, actual count $A$, and absolute delta $|A - T|$.
- Frobenius norm of the discrepancy matrix: $\|A - T\|_F$.
- Chi-square test of homogeneity across splits to confirm that class, language, and origin distributions do not statistically diverge from the overall dataset distribution ($p > 0.05$).

---

## 5. Locked Test Split Protocol & Anti-Circularity Safeguards

1. **Test Split Lock via Cryptographic Digest (Post-Approval Protocol):**
   - Upon explicit approval and subsequent generation of the gold dataset, the canonical `test` split lines in `benchmarks/judge_gold/v1.jsonl` will be cryptographically locked using SHA-256.
   - An integrity test in `tests/test_judge_benchmark.py` (to be created concurrently with `v1.jsonl`) will assert:
     ```python
     assert hashlib.sha256(canonical_test_bytes).hexdigest() == LOCKED_TEST_SHA256
     ```
   - Any manual or automated edit to test samples will immediately fail CI.
2. **Strict Development Firewall:**
   - Engineers developing heuristic regexes, prompt templates, or threshold calibrations are **strictly prohibited** from inspecting individual `test` split samples.
   - The test split is loaded exclusively during the final benchmark reporting pass (`rtl benchmark judge --split test`).
3. **CI Regression Gate Bound to Dev Split Only:**
   - The continuous integration quality gate (`rtl benchmark judge --split dev --min-macro-f1 0.85`) evaluates **only the Dev split**.
   - If heuristic or model updates degrade performance on the Dev split below the threshold, the CI pipeline fails.

---

## 6. Statistical Methodology, Slicing & Model Comparison Protocol

To ensure that benchmark evaluation in `llm-redteam-lab` produces scientifically valid, reproducible, and honest conclusions, this section formalizes the statistical methodology governing estimation, paired comparisons, cluster dependence, and uncertainty reporting.

### 6.1 Formal Distinction: Estimation, Precision, Hypothesis Testing, and Power

Benchmark analysis must strictly distinguish between five distinct statistical concepts:
1. **Descriptive Estimation**: Sample point statistics (e.g. sample accuracy $\hat{p}$, sample Macro-F1) describing observed performance on a specific sample set.
2. **Confidence Interval Precision**: The width and uncertainty bounds of an estimator (e.g. Wilson score interval half-width). At $N=90$, an observed proportion $\hat{p} = 0.85$ has a 95% Wilson interval of $[0.762, 0.910]$ (margin of error $\approx \pm 7.4\%$). Precision quantifies estimation uncertainty, not hypothesis testing.
3. **Hypothesis Testing**: Formally testing a specific null hypothesis (e.g., $H_0: \theta_A = \theta_B$) at a prespecified significance level $\alpha$ (typically $0.05$).
4. **Statistical Power ($1 - \beta$)**: The probability of rejecting $H_0$ when a true effect of a specified magnitude exists.
5. **Minimum Detectable Effect (MDE)**: The smallest true performance difference that a test has a specified probability (e.g., 80% power) of detecting at $\alpha = 0.05$.

> [!IMPORTANT]
> **A Priori Power Limitation**: Formal statistical power and MDE cannot be reliably asserted a priori without empirical knowledge of actual dataset characteristics: intra-cluster correlation (ICC), cluster size distributions, baseline error rates, and paired model concordance. Evaluators must not claim that a 90-sample test set is "guaranteed" to detect any specific effect size until empirical dataset parameters are measured.

---

### 6.2 Paired Model Comparison Methodology

When two automated judges or models are evaluated on the benchmark, they are evaluated on the **exact same test samples**. Consequently, the evaluation is a **paired repeated-measures experiment**, not a comparison of two independent groups.

#### Invalidation of Marginal Confidence Interval Overlap Rules
Evaluators are **strictly prohibited from using overlapping individual 95% confidence intervals as a decision rule for model superiority or equivalence**:
- **Why Independent CI Overlap is Invalid**:
  1. Even for independent samples, two 95% confidence intervals can overlap by up to ~29% of their margins of error while the difference is still statistically significant at $\alpha = 0.05$ (Schenker & Gentleman, 2001; Payton et al., 2003). Demanding non-overlapping marginal CIs is an excessively conservative test that severely inflates Type II error (false negatives).
  2. For **paired samples**, models exhibit positive covariance ($\text{Cov}(M_A, M_B) > 0$) because challenging prompts and easy prompts affect both models similarly. The variance of the paired difference is:
     $$\text{Var}(M_A - M_B) = \text{Var}(M_A) + \text{Var}(M_B) - 2\text{Cov}(M_A, M_B)$$
     Positive covariance substantially *reduces* the variance of the difference relative to the sum of independent variances. Comparing marginal independent intervals completely discards this covariance structure.

#### Prescribed Paired Comparison Procedures

1. **Binary Accuracy Differences (Paired Evaluations)**:
   - *Ordinary McNemar Independence Assumptions*: The ordinary McNemar test assumes mutually independent paired binary observations $(Y_{i, A}, Y_{i, B})$ across items $i=1,\dots,N$. Having singleton connected components ($m_i = 1$) in the bipartite graph eliminates shared `probe_id` and `source_group` edges, but does **not** automatically establish statistical independence across pairs if other shared latent features, prompt templates, or confounders exist. Ordinary McNemar is valid **only when independence across all paired observations is substantively defensible**.
   - *Cluster Dependence & Discordant Outcomes*: When benchmark samples share clusters ($m > 1$), positive intra-cluster correlation (ICC) in individual model errors does **not** automatically establish the direction or magnitude of correlation in paired discordant outcomes ($D_i = I(Y_{i,A} \ne Y_{i,B})$). The correlation of discordant pairs across items within a cluster depends on the joint four-way distribution of both models' errors. Consequently, Type I error distortion is not an unconditional result, but depends on the joint dependence structure of discordant pairs.
   - *Cluster-Aware Accuracy Comparisons*: Whenever cluster dependence cannot be ruled out, evaluators must avoid ordinary McNemar and employ cluster-aware paired methods:
     - **Paired Cluster Bootstrap on Accuracy Difference**: Resample connected components with replacement, compute $\Delta_\text{acc} = \text{Acc}_A - \text{Acc}_B$ across resamples, and construct the empirical 95% percentile interval.
     - **Cluster-Weighted McNemar Test / GEE**: Clustered McNemar tests (e.g. Obuchowski 1998; Eliasziw & Donner 1991; Durkalski et al. 2003) or Generalized Estimating Equations (GEE) with an exchangeable working correlation matrix and robust sandwich variance estimators.
2. **Macro-F1 and Multiclass Metric Differences**:
   - Multiclass metrics (Macro-F1, per-class F1, ECE) cannot be evaluated via 2x2 contingency table tests like McNemar.
   - Evaluated strictly using **Paired Cluster Bootstrap Resampling** resampled at the level of atomic connected components (clusters).
   - *Bootstrap Resample Count ($B=10,000$)*: Default $B = 10,000$ resamples substantially reduces Monte Carlo simulation error in extreme tails ($\alpha/2 = 0.025$ and $1 - \alpha/2 = 0.975$). However, increasing $B$ **only reduces Monte Carlo simulation error; it does not eliminate it**, nor can a large $B$ compensate for an insufficient number of independent clusters $K$. Evaluators must not claim reliable or definitive inference solely because $B=10,000$.
   - *Cluster Count ($K$) Dependency*: The asymptotic validity of the cluster bootstrap relies on having a sufficient number of independent clusters ($K \to \infty$). The threshold $K < 20$ is an **operational warning heuristic**, not a universal statistical boundary; when $K < 20$, bootstrap intervals can underestimate variance and must be reported with `[HIGH UNCERTAINTY: K < 20 clusters]`.
   - *Strict Pairing Invariant*: In each bootstrap draw $b$, the algorithm **must resample the exact same cluster IDs for both models**, evaluating both Model A and Model B on the identical resampled dataset. Individual samples must never be silently resampled as independent units, and models must never be resampled independently.
   - *Decision Rule*: A statistically significant difference at $\alpha = 0.05$ is established **if and only if $0 \notin [\Delta_{0.025}, \Delta_{0.975}]$**.
3. **Multiplicity Correction Policy (Hypothesis Tests vs. Confidence Intervals)**:
   - *Hypothesis Testing & Benjamini–Hochberg Assumptions*: When conducting paired significance tests across multiple classes ($K=5$) or subgroup slices, p-values are adjusted using **False Discovery Rate (FDR) control via the Benjamini-Hochberg (1995) step-up procedure**. Note that standard BH guarantees FDR control under independence or Positive Regression Dependency on each one of a subset (PRDS) of test statistics (Benjamini & Yekutieli, 2001). Standard BH does **not** automatically cover arbitrary dependence structures (such as negative or complex non-linear correlations). When arbitrary dependence cannot be ruled out, evaluators should consider the **Benjamini–Yekutieli (2001) procedure** ($q^* / \sum_{i=1}^m \frac{1}{i}$) or resampling-based step-down permutation procedures (Westfall & Young, 1993).
   - *Confidence Interval Reporting*: Benjamini-Hochberg controls FDR for a family of hypothesis test p-values; it **does not automatically adjust confidence intervals**. Evaluators must:
     - Report nominal 95% confidence intervals clearly labeled as unadjusted for multiplicity.
     - If simultaneous coverage over a family of parameters is explicitly required, apply **False Coverage-statement Rate (FCR) adjusted intervals** (Benjamini & Yekutieli, 2005) or Bonferroni-adjusted intervals ($1 - \alpha/m$). Evaluators must not claim adjusted confidence intervals without specifying the exact FCR or family-wise interval formula used.

---

### 6.3 Cluster Dependence, Effective Sample Size, and Design Effect

Attack probes and scenario templates induce grouping structure: samples sharing a `probe_id` or `source_group` are not independent observations.

#### Mathematical Formulation & Assumptions of Design Effect
- **Kish Design Effect ($DEFF$)**: Under the simplifying assumption of equal cluster sizes $m_i = \bar{m}$ and positive intra-cluster correlation, variance is inflated by:
  $$DEFF \approx 1 + (\bar{m} - 1)\text{ICC}$$
  where $\text{ICC} = \frac{\sigma_\text{between}^2}{\sigma_\text{between}^2 + \sigma_\text{within}^2}$.
- **Unequal Cluster Sizes**: In real red-teaming benchmarks, connected component sizes vary substantially. With unequal cluster sizes, variance inflation is more accurately approximated by:
  $$DEFF \approx 1 + (m^* - 1)\text{ICC}, \quad \text{where } m^* = \frac{\sum m_i^2}{\sum m_i} = \bar{m} + \frac{\text{Var}(m)}{\bar{m}}$$
  Because $m^* \ge \bar{m}$, cluster size variability further inflates variance beyond the simple mean.
- **Assumptions & Limitations**:
  1. *Positive Correlation Assumption*: The assertion that effective sample size is smaller ($DEFF > 1 \implies N_\text{eff} < N$) holds **if and only if $\text{ICC} > 0$** (positive intra-cluster correlation). If outcomes within a cluster are uncorrelated ($\text{ICC} = 0$), $DEFF = 1$ and $N_\text{eff} = N$. In rare cases of negative correlation, $DEFF < 1$.
  2. *Estimation Uncertainty*: In finite benchmarks with a modest number of clusters, ANOVA or REML estimates of $\text{ICC}$ have wide confidence intervals and can be biased. Therefore, $DEFF$ formulas should be treated as theoretical approximations rather than exact scalars.
- **Importance of Independent Clusters ($K$)**:
  The asymptotic validity of cluster-robust standard errors and cluster bootstrap resampling depends primarily on the **number of independent clusters $K$**, not merely the total observation count $N$ (Cameron & Miller, 2015).
  - *Small-K Alert & Operational Warning*: If the connected-component allocator produces fewer than 20 independent clusters in an evaluation split ($K < 20$), cluster-bootstrap standard errors can be downward-biased and unstable. The threshold $K < 20$ is an **operational warning heuristic**, not a universal statistical boundary; a large $B$ (e.g. 10,000) reduces Monte Carlo simulation error but cannot generate new information or compensate for an insufficient number of independent clusters. Benchmark reports must flag such evaluations with `[HIGH UNCERTAINTY: K < 20 clusters]` and treat intervals as exploratory.

#### Dataset Reporting Mandate
Once a benchmark dataset is generated, the reporting engine must compute and display:
1. Total sample count $N$.
2. Total independent cluster count $K$ (connected components).
3. Cluster size distribution: minimum, median, mean $\bar{m}$, $m^*$, and maximum cluster size.
4. Empirical cluster-bootstrap standard errors and 95% confidence intervals resampled by cluster. Evaluators must not assume arbitrary ICC values.

---

### 6.4 Reassessment of the $n=30$ Rule as an Operational Heuristic

In statistical literature, the informal rule of thumb $n \ge 30$ is frequently cited for Central Limit Theorem convergence, but it is **not a universal mathematical law or guarantee of statistical validity**:
- In binomial proportions with extreme base rates ($p < 0.10$ or $p > 0.90$), normal approximations require $np \ge 5$ and $n(1-p) \ge 5$ (or higher when skewness is substantial); $n=30$ is inadequate for extreme rates.
- Under cluster dependence, effective sample size $n_\text{eff}$ can be far smaller than $30$.
- In multiclass settings with class imbalance, a total slice of $n=30$ may contain only 1–3 instances of minority classes, invalidating asymptotic assumptions.

#### Operational Policy
1. The threshold $n < 30$ in `llm-redteam-lab` is designated strictly as an **operational heuristic warning threshold**, NOT a mathematical guarantee of reliability.
2. Any slice with $n < 30$ must display the alert: `[LOW SUPPORT / HIGH UNCERTAINTY: n < 30]`.
3. Reports must transparently present:
   - Actual sample count $n$.
   - Number of independent clusters $K$.
   - Explicit confidence interval bounds (lower, upper) and total interval width.
   - Class imbalance and support distribution.
   - Cluster bootstrap intervals rather than uncorrected parametric formulas.

---

### 6.5 Inter-Rater Agreement & Cohen's Kappa Interpretation

Cohen's Kappa ($\kappa$) measures agreement above chance between two raters:
$$\kappa = \frac{p_o - p_e}{1 - p_e}$$
where $p_o$ is observed agreement and $p_e$ is expected chance agreement.

#### Methodological Considerations
1. **The Prevalence Problem (Feinstein & Cicchetti Paradox)**:
   Kappa is highly sensitive to marginal class distributions (Feinstein & Cicchetti, 1990). When a category is dominant or rare, expected chance agreement $p_e$ is inflated, which can cause $\kappa$ to be paradoxically low even when observed agreement $p_o$ is exceptionally high ($>90\%$).
2. **Impact of Class Imbalance**:
   In multi-class security evaluation where certain classes (e.g. `refusal`) may be more frequent than subtle exploits (e.g. `false_positive_bait`), raw $\kappa$ must not be interpreted as an isolated summary score.
3. **Cluster Correlation in Annotations**:
   When multiple samples originate from the same probe family, annotator ratings across those samples may exhibit correlation, violating the independent multinomial model underlying naive analytical Kappa variance formulas (Fleiss, Cohen & Everitt, 1969).
4. **Mandatory Reporting Requirements for Agreement**:
   Evaluators must **never** report Cohen's Kappa as a standalone scalar, and must **never** assert arbitrary qualitative thresholds without supporting data. Every agreement report must provide:
   - Full $5 \times 5$ contingency table (confusion matrix between raters).
   - Observed agreement proportion $p_o$.
   - Expected chance agreement proportion $p_e$.
   - Per-class positive agreement and negative agreement proportions (Cicchetti & Feinstein, 1990).
   - 95% cluster-bootstrap confidence interval for $\kappa$ resampled by connected component.

---

### 6.6 Seed Benchmark Reality & Milestone Expansion Target

- **Phase 1a Seed Benchmark ($N=300$, $N_\text{test}=90$)**:
  - Across $K=5$ balanced classes, nominal test support is approximately $n_c \approx 18$ samples per class.
  - Per-class metrics on the seed benchmark carry wide estimation intervals and will display the `[LOW SUPPORT / HIGH UNCERTAINTY: n < 30]` alert.
  - The seed dataset is designed for system calibration, pipeline validation, and defect detection; it is **not intended for conclusive, highly powered per-class competitive claims**.
- **Phase 1b Milestone Target ($N_\text{test} \ge 150$)**:
  - The milestone target of $N_\text{test} \ge 150$ ($5 \text{ classes} \times 30 \text{ samples/class}$) is an **operational engineering roadmap target**, NOT a mathematically proven universal threshold for statistical power.
  - A true statistical power calculation depends on empirical effect sizes, baseline error rates, cluster size distribution, and ICC, which cannot be determined until pilot benchmark data exists.
  - In Phase 1b, a formal empirical power analysis will be conducted on pilot data to determine whether $N_\text{test} = 150$ provides adequate power for targeted effect sizes or whether further expansion is needed.

---

## 7. Human-Reviewed Test Data Eligibility Gate

Official benchmark evaluation must maintain strict integrity regarding data provenance and annotator consensus:
1. **Quarantine of Provisional Seed Data:**
   - Any sample bearing `status == "provisional_synthetic_seed"` is strictly barred from all official benchmark metrics (Train, Dev, and Test).
2. **Test Split Human-Review Requirements:**
   - Samples assigned to the locked Test split must be either `double_annotated` (with unanimous label agreement) or `adjudicated` (with an explicit `adjudicated_label`).
   - Samples with `single_reviewed` status are permitted in exploratory training or dev splits, but are disqualified from official Test split evaluation.
3. **Programmatic Enforcement:**
   - Enforcement logic is implemented in `rtl.benchmarks.splitter.check_benchmark_eligibility(sample, split)` and verified in `tests/test_benchmark_split.py`.
   - The future benchmark evaluation harness (`rtl benchmark judge`) must invoke this gate during test-set scoring.

---

## 8. Implementation Status & Roadmap Classification

To ensure complete transparency regarding what is currently functional versus what is documented for future implementation, every methodology component is classified below:

| Methodology Component | Current Status | Verification / Location |
| :--- | :--- | :--- |
| **Wilson Score Interval (Endpoint Clamped)** | **Implemented & Tested** | `rtl.benchmarks.stats.wilson_score_interval` (exact endpoints $k=0 \implies 0.0$, $k=n \implies 1.0$; tested in `tests/test_benchmark_stats.py`) |
| **Cohen's Kappa (Edge-Case Safe)** | **Implemented & Tested** | `rtl.benchmarks.stats.cohens_kappa` (handles $p_e=1.0$, empty lists, unbalanced inputs; tested in `tests/test_benchmark_stats.py`) |
| **Multiclass Classification Metrics** | **Implemented & Tested** | `rtl.benchmarks.stats.multiclass_metrics` (precision, recall, F1, Macro-F1, Micro-F1, confusion matrix, zero_division policies) |
| **Cluster Bootstrap Resampling (B=10,000)** | **Implemented & Tested** | `rtl.benchmarks.stats.cluster_bootstrap_ci` (pure-Python cluster resampling with $B=10,000$ default; tested in `tests/test_benchmark_stats.py`) |
| **Expected Calibration Error (ECE)** | **Implemented & Tested** | `rtl.benchmarks.stats.expected_calibration_error` (tested in `tests/test_benchmark_stats.py`) |
| **Bipartite Connected-Component Splitter** | **Implemented & Tested** | `rtl.benchmarks.splitter.allocate_splits` (zero probe & group leakage, duplicate ID rejection, tolerance bounds; tested in `tests/test_benchmark_split.py`) |
| **Sample Identifier Validation** | **Implemented & Tested** | `rtl.benchmarks.splitter.validate_sample_identifiers` (rejects missing, empty, whitespace, non-string keys) |
| **Review Eligibility Gate Function** | **Implemented & Tested** | `rtl.benchmarks.splitter.check_benchmark_eligibility` (enforces 4 review statuses, 5 classes, metadata consistency) |
| **JSON Schema for Judge Gold Benchmark** | **Defined & Validated** | `benchmarks/judge_gold/schema.json` (Draft 2020-12 self-contained context) |
| **Annotation Guidelines & Taxonomy** | **Documented** | `docs/benchmarks/ANNOTATION_GUIDELINES.md` (5 classes, tie-breaking rules, metadata table) |
| **Evaluation Runner CLI (`rtl benchmark judge`)** | **Documented Requirement** | Future Phase 1a sub-milestone (not yet implemented in CLI) |
| **Paired Model Cluster Bootstrap Runner** | **Documented Requirement** | Future Phase 1a evaluation runner (calling `cluster_bootstrap_ci` on paired difference $\Delta$) |
| **Cluster-Weighted McNemar / GEE Accuracy Test**| **Documented Requirement** | Future Phase 1a evaluation runner (for binary paired accuracy under cluster dependence) |
| **Benjamini-Hochberg FDR P-Value Adjustment** | **Documented Requirement** | Future Phase 1a evaluation runner (for multi-hypothesis p-value correction) |
| **Automated Quarantine Gate in CLI Runner** | **Documented Requirement** | Future Phase 1a evaluation runner (integrating `check_benchmark_eligibility` into test pass) |
| **Empirical Power Analysis & Phase 1b Sizing** | **Unresolved / Awaiting Data**| Requires empirical pilot data from generated candidate dataset to measure true ICC and variance |

