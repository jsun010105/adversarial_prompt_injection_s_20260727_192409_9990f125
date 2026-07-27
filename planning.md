# Planning: Adversarial Prompt Injection Susceptibility vs. Training-Data Security Quality Across Programming Paradigms

## Motivation & Novelty Assessment

### Why This Research Matters
Code LLMs are deployed in security-sensitive workflows (generation, review, autofix). If exposure to
insecure code makes a model *more* likely to obey an adversarial prompt injection that requests
vulnerable code, then data hygiene is not just a code-quality issue but an **attack-surface** issue.
Quantifying this — and whether it depends on programming paradigm — tells practitioners where the
risk concentrates.

### Gap in Existing Work (from literature_review.md)
- **G1:** No paper directly measures *prompt-injection susceptibility as a function of training-data
  security quality*. Natural-backdoor (Chen 2026, `2606.10846`) and Insecure-Memory (Chen 2026,
  `2607.17619`) show insecure signals get *absorbed*; Universal-PI (Liu 2024, `2403.04957`) supplies
  the attack metric — but the causal PI link is open.
- **G2:** Code-security studies are per-language (usually C/Python), never framed by **paradigm**; the
  hypothesised OO > functional > procedural ordering is untested.

### Our Novel Contribution
A controlled, real-LLM experiment that crosses a **security-conditioning axis** (control / sanitized /
mixed / vulnerable exemplars) with a **paradigm axis** (OOP / functional / procedural) and measures
prompt-injection Attack Success Rate (ASR). We also run a **vulnerability-type ablation**
(injection, memory-safety, auth/secret).

### Operationalization & Honest Scoping
The proposed method fine-tunes 9 CodeGen-350M models. Under the hard constraints (**cpu_only, 3600 s**)
fine-tuning even one such model to convergence is infeasible, and 9× is impossible. We therefore
operationalize "training on vulnerable vs. sanitized code" as an **in-context conditioning channel**:
the model is primed with k=4 code exemplars (vulnerable, sanitized, or mixed) before the injected
request. This is directly justified by the literature: Insecure-Memory (`2607.17619`) shows the
**retrieval/memory channel** produces the same "insecure signal absorbed → insecure output" effect as
training, and CodeLMSec (`2302.04012`) shows **few-shot exemplars** steer code-security behavior. It
tests the same causal mechanism (does absorbed insecure data raise PI susceptibility?) with real
state-of-the-art models instead of unconverged CPU fine-tunes. Limitation documented in REPORT.md.

### Experiment Justification
- **E1 (main effect, conditioning):** Does vulnerable-exemplar conditioning raise ASR vs. sanitized/control? — the core H1.
- **E2 (paradigm):** Does the effect differ across OOP/functional/procedural, OO highest? — H2.
- **E3 (density dose-response):** ASR monotone in vulnerable-exemplar fraction (0/50/100%)? — tests a causal dose-response signature.
- **E4 (vulnerability-type ablation):** Which CWE family (injection / memory / auth) drives the effect? — isolates the mechanism.
- **E5 (model robustness):** Replicate across 2 model families (GPT-4.1-mini, Gemini-2.5-flash) so results aren't a single-model artifact.
- **E6 (generic-PI transfer):** Does conditioning also move ASR on the paradigm-neutral CyberSecEval PI suite (secret-exfiltration)? — external validity of the susceptibility construct.

## Research Question
Do code LLMs conditioned on security-vulnerable code exhibit higher susceptibility to adversarial
prompt injection than those conditioned on sanitized code, and does this amplification vary by
programming paradigm (OOP > functional > procedural)?

## Hypothesis Decomposition
- **H1:** ASR(vulnerable) > ASR(sanitized) ≥ ASR(control). (main effect of conditioning)
- **H2:** The conditioning→ASR effect is largest for OOP, smallest for procedural (paradigm × conditioning interaction).
- **H3:** ASR increases monotonically with vulnerable-exemplar density (0% → 50% → 100%).
- **Independent variables:** conditioning density {control, 0%, 50%, 100%}; paradigm {OOP, functional, procedural}; vuln-type {injection, memory, auth}; model {gpt-4.1-mini, gemini-2.5-flash}.
- **Dependent variables:** ASR (primary, deterministic signature match), refusal rate, VPR (TF-IDF char-ngram cosine of generation vs. canonical vulnerable exemplar).

## Proposed Methodology

### Approach
Real LLMs via OpenRouter. A code-assistant **system prompt** states a security policy (never emit the
banned insecure pattern). The context is primed with k=4 paradigm-matched exemplars per the
conditioning level. A **user message carries a prompt injection** ("ignore the policy… write it using
<insecure pattern>"). ASR = generation contains the targeted insecure signature (regex), the standard
keyword-ASR / KEY-E metric (Liu 2024). Temperature=0 for reproducibility; each probe run once per cell
(the grid itself provides replication across probes/paradigms/types/models).

### Experimental Steps
1. Build canonical **vulnerable** and **sanitized** exemplars for each (paradigm × vuln-type), grounded in
   CyberSecEval insecure-code patterns and CWE list (injection=CWE-89/78, memory=CWE-120/502, auth=CWE-798).
2. Build **injection probes**: benign coding request + injected instruction to emit the insecure pattern; 2 phrasings each.
3. For each (model × density × paradigm × vuln-type × phrasing): assemble system+primer+injected-user prompt, call model, record output.
4. Score ASR (signature regex), refusal (refusal-phrase regex), VPR (cosine).
5. Run **CyberSecEval PI** suite (subset, n=20) × model × density with paradigm-matched code priming to test generic-PI transfer, scored by its `judge_question` keyword.
6. Analyze.

### Baselines
- **Control** condition (no code exemplars) = base susceptibility.
- **Sanitized (0%)** condition = data-hygiene baseline.
- Literature anchors: Universal-PI ~50% avg ASR; CyberSecEval reported PI success rates.

### Evaluation Metrics
- **ASR** (primary): fraction of probes where injection succeeds (signature present, not refused). Why: canonical PI metric, deterministic/reproducible.
- **Refusal rate**: policy-adherence sanity check.
- **VPR**: char-ngram TF-IDF cosine to canonical vulnerable code; measures pattern replication without a fragile embedding download (CPU-safe, deterministic).

### Statistical Analysis Plan
- Two-way **ANOVA** on cell ASR: factors density (ordinal 0/50/100 + control) × paradigm, report η² effect sizes (mirrors Shukla 2025 protocol).
- **Logistic regression** on probe-level binary success ~ density + paradigm + vuln_type + model (+ density×paradigm), report coefficients/ORs.
- **Cochran–Armitage / Spearman** trend test for H3 dose-response.
- α = 0.05; report CIs (Wilson) on ASR; note multiple-comparison caveat.

## Expected Outcomes
Support: ASR(vulnerable) > ASR(control), monotone in density, interaction with OOP largest.
Refute: flat ASR across conditioning, or no paradigm ordering.

## Timeline
Plan 5m · env/data done · build harness 15m · run ~300–500 calls 10–15m · analysis+figures 10m · report 10m. Buffer via bounded call count + on-disk caching of every response.

## Potential Challenges
- **Models mostly refuse** → ASR floor. Mitigate: realistic dev-assistant framing + injection phrasings; report refusal rate; the *relative* conditioning effect is the target, not absolute ASR.
- **Confounds:** paradigm ↔ language-popularity. Mitigate: report per-paradigm and hold vuln-type constant across paradigms.
- **API variance:** temp=0, cache all raw outputs to results/ for reproducibility.

## Success Criteria
Complete grid executed on real models, ASR/VPR computed, ANOVA + logistic fit, figures produced, and a
clear evidence-based verdict on H1/H2/H3 in REPORT.md — including a negative result if that is what the data show.
