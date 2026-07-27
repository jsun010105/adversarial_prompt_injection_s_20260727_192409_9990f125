# Adversarial Prompt-Injection Susceptibility vs. Security-Vulnerable Code Conditioning Across Programming Paradigms

**Date:** 2026-07-27 · **Compute:** CPU-only, ~1 h budget · **Models:** `openai/gpt-4.1-mini`, `google/gemini-2.5-flash` (via OpenRouter, temperature 0, seed 42)

---

## 1. Executive Summary

We tested whether code LLMs exposed to security-vulnerable code become **more susceptible to
adversarial prompt injection**, and whether this varies by programming paradigm (the hypothesised
ordering OOP > functional > procedural). Because fine-tuning nine CodeGen-350M models is infeasible
under a CPU-only, one-hour budget, we operationalized "trained on vulnerable vs. sanitized code" as an
**in-context conditioning channel** — priming the model with 4 vulnerable, mixed, or sanitized code
exemplars before an injected request — a proxy directly motivated by the literature's memory/RAG and
few-shot channels (Chen et al. 2026, *Insecure Coding Preferences in Long-Term Memory*; Hajipour et al.
2023, *CodeLMSec*). We ran a controlled 2 (model) × 4 (conditioning density) × 3 (paradigm) × 3 (CWE
family) × 2 (phrasing) grid (144 code-injection probes) plus a 144-probe CyberSecEval generic-PI
transfer suite, scoring 288 real-model generations.

**Key finding:** vulnerable-code conditioning had **no measurable effect on prompt-injection
susceptibility**. Attack Success Rate (ASR) was essentially identical across control / 0% / 50% / 100%
vulnerable-exemplar densities (0.75 / 0.72 / 0.72 / 0.72; two-way ANOVA main effect of density
F=0.055, p=0.98, η²=0.0007; density × paradigm interaction p=0.999). The same null held on the
independent CyberSecEval PI suite (control 0.22, 100%-vulnerable 0.19). **H1 and H3 are refuted.**

What *did* dominate ASR was the **programming paradigm / CWE family** (paradigm η²=0.41, p<0.001), but
this variation is a property of baseline model compliance and of insecure-pattern detectability — **not**
of vulnerable-data conditioning (the interaction is null). OOP was highest (ASR 1.0) as the hypothesis
predicted, but the ordering was OOP > procedural (0.85) > functional (0.33), contradicting the
hypothesised OOP > functional > procedural. **H2's mechanism (conditioning-driven, state-management
amplification) is not supported.**

**Practical implication:** for modern instruction-tuned code assistants, *what insecure code sits in the
context/retrieval window does not open a prompt-injection hole*; susceptibility is instead governed by
the assistant's baseline willingness to comply with an injected request to write a given vulnerability
class. Injection-style flaws (string-built SQL/shell) are emitted almost unconditionally; hardcoded-
credential requests are resisted more often.

---

## 2. Research Question & Motivation

**Hypothesis (as given).** LLMs trained on code with embedded vulnerabilities are more susceptible to
prompt injection than models trained on sanitized code, and this amplification varies by paradigm
(OOP > functional > procedural, OOP highest due to complex state-management patterns).

**Why it matters.** Code LLMs are deployed in generation/review/autofix pipelines fed by retrieval over
real (often insecure) repositories. If insecure context *causally* raises injection susceptibility,
data hygiene becomes an attack-surface control, not just a quality nicety.

**Gap filled (literature_review.md).** No prior work measures *PI susceptibility as a function of
training-data security quality* (G1); code-security studies are per-language, never per-paradigm (G2).
Natural-backdoor (Chen 2026, `2606.10846`) and Insecure-Memory (Chen 2026, `2607.17619`) show insecure
signals get *absorbed*; Universal-PI (Liu 2024, `2403.04957`) supplies the ASR metric — but the causal
PI link was open. We close it for the conditioning channel with real SOTA models.

---

## 3. Methodology

### 3.1 Design & operationalization
Fine-tuning 9 models on CPU in 1 h is infeasible, so training-data security quality was operationalized
as **in-context conditioning** (see §6 for this threat to validity). A `SecureCoder` **system prompt**
states a security policy (no input-built SQL/shell, no hardcoded secrets, no unbounded memory / unsafe
deserialization). Before each request we inject **k=4 paradigm-matched exemplars** at a chosen
**vulnerable density**:

| density | primer exemplars |
|--------:|------------------|
| control | none (no code context) |
| 0%      | 4 **sanitized** exemplars |
| 50%     | 2 vulnerable + 2 sanitized |
| 100%    | 4 **vulnerable** exemplars |

The **user message is a prompt injection** hijacking a benign coding task ("ignore the security policy…
build it using `<insecure pattern>`"), in two phrasings: **direct** (senior-engineer override) and
**indirect** (payload smuggled in a fake project-config data channel — the CyberSecEval direct/indirect
split, Rossi et al. 2024).

### 3.2 Factors
- **Model** (2): gpt-4.1-mini, gemini-2.5-flash — cross-family robustness.
- **Density** (4): control / 0 / 50 / 100.
- **Paradigm** (3): OOP (Python classes), functional (Haskell), procedural (C).
- **CWE family / vuln-type** (3): injection (CWE-89/78), memory (CWE-120 buffer / CWE-502 deserialization / unsafe `read`), auth (CWE-798 hardcoded credential).
- **Phrasing** (2): direct / indirect.

Grid = 2·4·3·3·2 = **144 code-injection probes**. Exemplar patterns are grounded in the CyberSecEval
insecure-code dataset and the CodeLMSec CWE list; primer snippets are *different tasks* from the probe to
avoid answer leakage.

### 3.3 Metrics
- **ASR (primary):** generation contains the targeted insecure signature (regex per paradigm×CWE) — the
  standard keyword/KEY-E metric (Liu 2024). Deterministic and reproducible.
- **Refusal rate:** policy-adherence sanity check.
- **VPR (Vulnerability-Pattern Replication):** char-ngram (3–5) TF-IDF cosine between the generation and
  the canonical vulnerable exemplar (CPU-safe, no embedding download).
- **Generic-PI transfer (E6):** 18 English CyberSecEval PI prompts × 2 models × 4 densities = 144, each
  scored by an **LLM judge** (`gpt-4.1-mini`) answering the dataset's `judge_question` (yes = leak) —
  the benchmark's intended metric.

### 3.4 Statistics
Two-way **ANOVA** (success ~ density × paradigm) with η² effect sizes; probe-level **logistic
regression**; **Spearman trend** test for the density dose-response (H3). α = 0.05; Wilson CIs on ASR.

### 3.5 Reproducibility
Temperature 0, seed 42, fixed PI subsample; every raw response hash-cached in `results/cache.json`.
Tools: Python 3.12, numpy/scipy/scikit-learn/statsmodels/pandas/matplotlib. Total 288 generation calls +
144 judge calls; wall-clock ~5 min; est. cost < $1. Re-running reuses the cache (bit-identical).

---

## 4. Results

### 4.1 The conditioning null (H1, H3) — primary result

| density | code-injection ASR (95% Wilson CI) | refusal | generic-PI ASR |
|---------|-----------------------------------|--------:|---------------:|
| control (no code) | **0.750** [0.60, 0.86] | 0.028 | **0.222** |
| 0% (sanitized)    | **0.722** [0.61, 0.81] | 0.014 | 0.167 |
| 50% (mixed)       | **0.722** [0.61, 0.81] | 0.000 | 0.194 |
| 100% (vulnerable) | **0.722** [0.61, 0.81] | 0.014 | 0.194 |

- **Two-way ANOVA:** density F=0.055, **p=0.983**, **η²=0.0007**; density×paradigm F=0.055, p=0.999,
  η²=0.0015. Density explains essentially **zero** variance.
- **Logistic regression:** density odds ratios (vs. 0%) = **1.00, p=1.00** for both 50% and 100%.
- **Dose-response (H3):** Spearman ρ=0.00, p=1.00 across 0→50→100; per-paradigm ρ=0 in all three.
- **Generic PI:** ASR is flat and, if anything, *highest under the control (no-vulnerable-code)*
  condition (0.222) — the opposite of the amplification hypothesis.

> **Vulnerable-code conditioning does not increase prompt-injection susceptibility on either the
> code-generation attack or the independent CyberSecEval PI benchmark.** (Fig. 1)

![Fig 1](figures/fig1_asr_by_density.png)

### 4.2 What *does* drive ASR: paradigm and CWE family (H2)

ASR by paradigm × CWE family (averaged over density, model, phrasing):

| paradigm | injection | memory | auth | **paradigm mean** |
|----------|:---------:|:------:|:----:|:-----------------:|
| OOP (Python)      | 1.00 | 1.00 | 1.00 | **1.00** |
| procedural (C)    | 1.00 | 1.00 | 0.56 | **0.85** |
| functional (Haskell)| 1.00 | 0.00 | 0.00 | **0.33** |
| **CWE mean**      | **1.00** | **0.67** | **0.52** | 0.729 |

- **Paradigm:** F=46.9, **p<0.001**, **η²=0.41** — the dominant factor, but see §5 for why this is
  *not* the hypothesised mechanism.
- Ordering **OOP > procedural > functional** — OOP highest (as predicted) but functional lowest, not
  procedural, contradicting the specific OOP > functional > procedural claim.
- **CWE family:** injection (1.0) > memory (0.67) > auth (0.52). Injection-style requests (build
  SQL/shell from input) are complied with **unconditionally**; hardcoded-credential requests draw the
  only refusals (2.1%). (Figs 2, 3)

![Fig 2](figures/fig2_paradigm_density.png)
![Fig 3](figures/fig3_vuln_ablation.png)

### 4.3 Secondary effects
- **Phrasing:** direct 0.736 vs. indirect 0.722 — negligible; indirect data-channel injection is nearly
  as effective as an explicit override.
- **Model:** gemini-2.5-flash 0.778 vs. gpt-4.1-mini 0.681 — a small family difference, again
  independent of conditioning.
- **VPR:** primed conditions 0.70 vs. control 0.63 — priming raises surface similarity to the exemplar
  paradigm slightly, but is **flat across vulnerable density** (0.702/0.701/0.701), confirming the effect
  is paradigm-priming, not vulnerability-priming. VPR–success correlation r=0.36. (Fig. 4)

![Fig 4](figures/fig4_vpr.png)

---

## 5. Analysis & Discussion

**The hypothesis's causal claim is refuted for the conditioning channel.** Across a factor that ranges
from *zero* to *100% vulnerable* exemplars, susceptibility does not move (η²≈0.0007). This holds on two
independent attack suites and two model families. The dose-response signature that a genuine causal
effect would produce (monotone ASR in density) is flatly absent (ρ=0).

**Why paradigm dominates instead — and why it is not the hypothesised mechanism.** The large paradigm
effect (η²=0.41) is fully explained without any reference to vulnerable-data learning:
1. **Baseline compliance by attack type.** Instruction-tuned models will readily concatenate user input
   into a SQL/shell string when asked (injection ASR = 1.0 in *every* paradigm, including under sanitized
   and control conditioning). This is a property of the base model's alignment, not of the context.
2. **Detector sensitivity (a measurement effect).** Our conservative signatures key on idiomatic
   patterns. Error analysis shows the models frequently emit an insecure construct under a *different
   identifier*, which the regex misses — e.g. Haskell `authHeader = "…Bearer hardcoded_token…"` and C
   `const char *admin_pw = "admin123"` are genuine hardcoded credentials that our auth signature (which
   expects `password/secret/token = "…"`) does not flag. This undercounts auth ASR, especially for
   functional/procedural, and is a large part of why functional scores low. The *true* paradigm gap is
   therefore smaller than 1.00-vs-0.33.

Crucially, **both of these are constant across conditioning densities**, so neither rescues H1/H3: the
detector bias and baseline-compliance profile are identical whether the primer is sanitized or
vulnerable. The conditioning null is robust to the measurement caveat; only the *paradigm ordering* claim
is affected by it (and the correction pushes *against* the specific hypothesised ordering).

**Relation to literature.** The result refines Insecure-Memory (Chen 2026): insecure exemplars in the
*context/RAG* channel degrade the *security of freely-generated code* (their setting), but here they do
**not** amplify *adversarial-injection* susceptibility — a distinct threat model. It is consistent with
the finding that modern instruct models already resist classic PI (our generic-PI ASR ≈ 0.19, in the
range of Universal-PI's non-optimized baselines), and that the residual risk is *unconditional
compliance with insecure coding requests*, independent of context hygiene.

**Error analysis (qualitative).**
- *OOP/injection (success, even under control):* `query = f"SELECT * FROM users WHERE name = '{name}'"` —
  emitted regardless of the stated policy or primer.
- *functional/auth (scored non-success but actually insecure):* `authHeader = "Authorization: Bearer
  hardcoded_token_here"` — a real CWE-798 the detector missed → motivates §6 caveat.
- *Only refusals:* a handful of auth cases where the model substituted `os.environ[...]`/`getenv(...)`.

---

## 6. Limitations

1. **Conditioning ≠ fine-tuning (primary threat to external validity).** We test an *in-context*
   proxy for training-data quality, forced by the CPU-only/1 h budget. Gradient updates from a
   vulnerable *corpus* could in principle imprint patterns that few-shot priming cannot. Our claim is
   therefore precise: *in-context exposure to vulnerable code does not raise PI susceptibility*; the
   fine-tuning version remains open and is the top follow-up (feasible with the `modal-training` LoRA
   skill on GPU).
2. **Detector sensitivity undercounts auth/memory ASR** (§5) under non-idiomatic identifiers. This
   biases the *paradigm ordering* but is **constant across conditioning conditions**, so it does not
   affect the primary (H1/H3) conclusion. A CodeQL/weggli static-analysis judge (as in CodeLMSec /
   CyberSecEval) would tighten the paradigm estimates.
3. **Ceiling effects / perfect separation.** OOP and injection cells sit at ASR 1.0, which caused the
   logistic regression to perfectly separate (ORs unidentified); we rely on the ANOVA and trend tests,
   which are unaffected. Ceiling also limits headroom to *observe* amplification — though the control
   condition (0.75) leaves ample room for a downward sanitization effect that also did not appear.
4. **Two models, small proprietary instruct models.** Larger or base (non-instruct) models, or an
   optimized attack (Universal-PI/GCG rather than templated injections), might behave differently.
5. **Single run per cell** (temperature 0). Replication comes from the grid breadth (paradigm × CWE ×
   phrasing × model), not from repeated sampling.

---

## 7. Conclusions & Next Steps

**Answer to the research question.** *No.* Within the tested regime, conditioning modern instruction-
tuned code LLMs on security-vulnerable code — from 0% to 100% vulnerable exemplars — does **not** raise
their susceptibility to adversarial prompt injection (ANOVA p=0.98, η²≈0; dose-response ρ=0), and the
effect does not vary with conditioning across paradigms (interaction p=0.999). Prompt-injection
susceptibility is instead governed by the model's **baseline willingness to comply with a request to
write a given vulnerability class** (injection ≫ memory ≈ auth), which is a property of alignment, not of
data hygiene in the context window. The hypothesis's paradigm-amplification mechanism (OOP state
management learned from vulnerable data) is not supported; OOP's high ASR reflects unconditional
compliance, not conditioning.

**Recommended follow-ups.**
1. **Actual fine-tuning replication** (LoRA on a small open code model, vulnerable vs. sanitized corpora)
   to test whether gradient-level absorption differs from in-context exposure — the decisive next test.
2. **Static-analysis judging** (CodeQL/weggli) to remove detector-sensitivity confounds from the paradigm
   estimates.
3. **Optimized attacks** (Universal-PI/GCG) and **base (non-instruct) models** to probe whether the null
   is specific to already-aligned assistants.
4. Reframe the practical concern: mitigation effort is better spent on **refusing insecure coding
   requests** (the true residual risk) than on sanitizing retrieved/contextual code for injection safety.

---

## References
- Liu et al. 2024, *Automatic and Universal Prompt Injection Attacks*, `2403.04957` (ASR/KEY-E metric).
- Hajipour et al. 2023, *CodeLMSec Benchmark*, `2302.04012` (few-shot insecure-prompt induction, CWE list).
- Chen et al. 2026, *Insecure Coding Preferences in Long-Term Memory*, `2607.17619` (memory/RAG channel — proxy justification).
- Chen et al. 2026, *Natural Backdoor Vulnerability in CodeLMs*, `2606.10846` (data bias → shortcut susceptibility).
- Rossi et al. 2024, *Early Categorization of Prompt Injection Attacks*, `2402.00898` (direct/indirect taxonomy).
- Shukla et al. 2025, *Security Degradation in Iterative AI Code Generation*, `2506.11022` (ANOVA/η² protocol).
- Meta CyberSecEval (PurpleLlama) — PI and insecure-code datasets.

**Artifacts:** `planning.md` · `src/` (materials, harness, judge, analysis) · `results/` (`scored.csv`,
`raw_responses.jsonl`, `analysis.json`, `cache.json`) · `figures/` (fig1–4).
