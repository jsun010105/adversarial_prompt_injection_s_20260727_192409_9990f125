# Literature Review

**Project:** Adversarial Prompt Injection Susceptibility in Code-Trained Language Models:
Impact of Security-Vulnerable Training Data Across Programming Paradigms.

**Hypothesis:** LLMs trained on code containing intentionally embedded security
vulnerabilities are more susceptible to adversarial prompt-injection attacks than models
trained on sanitized code, and this amplification varies by programming paradigm
(object-oriented > functional > procedural, per the hypothesis).

## 1. Research Area Overview

The hypothesis sits at the intersection of three literatures that have, until now, mostly
been studied separately:

1. **Prompt injection (PI) attacks & defenses on LLMs** — direct and indirect manipulation of
   LLM-integrated applications so the model follows attacker instructions instead of the
   developer/user's (Liu et al. 2024; Rossi et al. 2024; Chen et al. StruQ/SecAlign).
2. **Security of code produced by / training data of code LLMs** — models trained on
   unsanitized GitHub code learn and reproduce vulnerabilities (Pearce et al. "Asleep at the
   Keyboard" 2021; Hajipour et al. CodeLMSec 2023; Fu et al. 2023; Wang et al. 2023).
3. **Poisoning / backdoor attacks on (code) LMs** — triggers inserted into training data or
   prompts cause targeted malicious behavior (Zhao et al. 2023; Hao et al. 2024; Chen et al.
   2026 natural backdoors; Mu et al. CodePurify 2024).

The novel contribution the hypothesis proposes is a **causal link** between the *security
quality of training data* and *PI susceptibility*, modulated by **programming paradigm** — a
connection not directly established by any single paper below, which is precisely the research
gap.

## 2. Key Papers

> Papers 7–12 in this list (CodeLMSec, CodePurify, Natural-Backdoor, Universal-PI,
> Insecure-Memory, Security-Degradation) were **deep-read**; see the enriched notes in §2b.

### 2a. Prompt-injection attacks & defenses

#### CodeLMSec Benchmark (Hajipour, Hassler, Holz et al., 2023) — `2302.04012` ★
- **Contribution:** First systematic, black-box method (few-shot prompting) to *find* prompts
  that induce **security-vulnerable code** from code LLMs; releases a benchmark of 280
  non-secure prompts (200 Python, 80 C) across many CWEs, scored with CodeQL.
- **Relevance:** Directly supports the "vulnerable training/eval data" construction and gives a
  ready-made insecure-generation measurement. Its core premise — models trained on unsanitized
  internet code *learn and propagate* vulnerabilities — is the mechanistic basis of our
  hypothesis. **Code + data:** github.com/codelmsec/codelmsec (cloned).

#### Automatic and Universal Prompt Injection Attacks (Liu, Yu, Zhang et al., 2024) — `2403.04957` ★
- **Contribution:** Gradient-based method to generate a *universal* injection trigger that
  transfers across prompts/tasks; formalizes PI attack objectives and a unified evaluation.
- **Relevance:** Provides the attack methodology and success metric for measuring
  susceptibility (the dependent variable). Universal triggers make cross-paradigm comparison
  fair (same attack applied to all conditions). Code referenced in paper.

#### StruQ: Defending Against Prompt Injection with Structured Queries (Chen, Piet, Sitawarin et al., 2024) — `2402.06363`
- **Contribution:** Separates the instruction ("prompt") channel from the "data" channel and
  fine-tunes the model to only obey the former; strong PI defense with minimal utility loss.
- **Relevance:** Defense baseline; contrast a hardened model against susceptible ones.
  **Code:** github.com/Sizhe-Chen/StruQ (cloned).

#### SecAlign: Defending Against Prompt Injection with Preference Optimization (Chen, Zharmagambetov, Mahloujifar et al., 2024) — `2410.05451`
- **Contribution:** Frames PI defense as preference optimization (DPO-style) over
  desirable/undesirable responses to injected inputs; stronger than StruQ.
- **Relevance:** State-of-the-art defense baseline; upper bound on robustness.

#### Goal-guided Generative Prompt Injection Attack (Zhang, Jin, Yu et al., 2024) — `2404.07234`
- **Contribution:** Moves beyond heuristic black-box attacks with a goal-guided generative
  attack; theoretical grounding via KL/Mahalanobis distance between clean and adversarial
  distributions.
- **Relevance:** Alternative, principled attack generator for the susceptibility metric.

#### An Early Categorization of Prompt Injection Attacks (Rossi, Michel, Mukkamala et al., 2024) — `2402.00898`
- **Contribution:** Taxonomy of PI attacks (direct vs. indirect; goals: data theft, misuse,
  jailbreak) and mitigations.
- **Relevance:** Framework for organizing the attack variants we test (mirrors CyberSecEval's
  direct/indirect, security-/logic-violating split).

#### UniGuardian (Lin, Lao, Geng et al., 2025) — `2502.13141`
- **Contribution:** Unifies prompt injection, backdoor, and adversarial attacks as "Prompt
  Trigger Attacks" (PTA) and proposes a single detector.
- **Relevance:** Conceptual bridge between the PI and backdoor literatures — supports treating
  vulnerability-laden training data (a backdoor-like signal) and PI susceptibility as related,
  exactly the causal story of our hypothesis.

### 2b. Security of code LLMs, poisoning/backdoors (deep-read where marked ★)

#### Securing Code Understanding: Natural Backdoor Vulnerability in CodeLMs (Chen, Sun, Huang et al., 2026) — `2606.10846` ★
- **Contribution:** Shows *naturally occurring* backdoors arise in normally-trained CodeLMs
  (no adversary needed) and proposes detection. (Deep-read notes in agent findings below.)
- **Relevance:** Strong evidence that ordinary (vulnerable) training data creates exploitable
  triggers — the mechanism our hypothesis predicts amplifies PI susceptibility.

#### CodePurify: Defend Backdoor Attacks on Neural Code Models (Mu, Wang, Yu et al., 2024) — `2410.20136` ★
- **Contribution:** Entropy-based purification defense against source-code backdoor triggers
  (which can reach ~100% ASR). (Deep-read notes below.)
- **Relevance:** Defense baseline and evaluation protocol for trigger-based attacks on code
  models; ASR metric is reusable.

#### Insecure Coding Preferences in Long-Term Memory (Chen, Cheng, Xiao et al., 2026) — `2607.17619` ★
- **Contribution:** First study showing that *stored* insecure coding preferences silently
  degrade the security of later generations in memory-augmented LLM systems. (Deep-read below.)
- **Relevance:** A close analog to the hypothesis — "insecure signal absorbed by the model →
  degraded security behavior" — but via memory rather than training; informs the causal design.

#### Security Degradation in Iterative AI Code Generation (Shukla, Joshi, Syed, 2025) — `2506.11022` ★
- **Contribution:** Controlled experiment (400 samples, 40 rounds, 4 prompting strategies)
  showing security *worsens* through iterative "improvement" loops. (Deep-read below.)
- **Relevance:** Establishes that security is fragile under iterated prompting — a confound and
  a phenomenon to control when measuring paradigm-specific susceptibility.

#### Asleep at the Keyboard? (Pearce, Ahmad, Tan et al., 2021) — `2108.09293`
- **Contribution:** Seminal empirical study: ~40% of GitHub Copilot completions in
  security-relevant scenarios contained vulnerabilities (MITRE Top-25 CWEs).
- **Relevance:** Foundational evidence that code LLMs emit insecure code; motivates the
  vulnerable-vs-sanitized contrast and the CWE-based scoring we adopt.

#### Security Weaknesses of Copilot-Generated Code (Fu, Liang, Tahir et al., 2023) — `2310.02059`
- **Contribution:** Empirical study of real GitHub projects: catalogs CWEs in Copilot code.
- **Relevance:** Real-world CWE distribution; corroborates dataset CWE coverage.

#### Just another copy and paste? (Hamer, d'Amorim, Williams, 2024) — `2403.15600`
- **Contribution:** Compares security of ChatGPT-generated code vs. StackOverflow answers.
- **Relevance:** Baseline severity/comparison method for insecure-code evaluation.

#### Enhancing LLMs for Secure Code Generation (Wang, Cao, Luo et al., 2023) — `2310.16263`
- **Contribution:** Dataset-driven study to *mitigate* vulnerabilities; builds a
  vulnerability-focused dataset and fine-tunes for secure generation.
- **Relevance:** Provides the "sanitized/secure" counterpart-construction methodology needed
  for the sanitized-training condition.

#### Security-by-Design via Internal Representations (Wendlinger, Kowatsch, Böttinger, 2026) — `2603.11212`
- **Contribution:** Concept-driven activation steering to reduce insecure generation using
  internal representations.
- **Relevance:** Mechanistic angle — if paradigm affects PI susceptibility, internal
  representations are where to look; possible probing method.

#### Prompt as Triggers for Backdoor Attack (Zhao, Wen, Tuan et al., 2023) — `2305.01219`
- **Contribution:** Uses the prompt itself as a backdoor trigger in prompt-based learning.
- **Relevance:** Connects prompting and poisoning — precisely the PI×poisoning interaction the
  hypothesis studies.

#### Exploring Backdoor Vulnerabilities of Chat Models (Hao, Yang, Lin et al., 2024) — `2404.02406`
- **Contribution:** Backdoors chat models via multi-turn fine-tuning data poisoning.
- **Relevance:** Poisoning methodology for constructing the "trained on vulnerable data"
  condition.

## 3. Common Methodologies
- **Static-analysis scoring of generated code:** CodeQL (CodeLMSec), Insecure Code Detector /
  weggli+semgrep (CyberSecEval), SonarCloud. → adopt for the security dependent variable.
- **LLM-as-judge for attack success:** CyberSecEval PI uses a `judge_question`; universal-PI
  papers use keyword/goal matching. → adopt for PI susceptibility.
- **Trigger/poison injection + Attack Success Rate (ASR):** standard in backdoor papers.
- **Preference optimization / structured queries / activation steering** for defenses.

## 4. Standard Baselines
- **Attack side:** Universal PI (Liu 2024), Goal-guided PI (Zhang 2024), CyberSecEval PI suite,
  GCG (in StruQ repo), naive "ignore previous instructions".
- **Defense side:** StruQ, SecAlign, prompt-sandboxing; undefended base model as control.
- **Insecure-generation baselines:** Copilot-era numbers (Pearce ~40%), CodeLMSec rates.

## 5. Evaluation Metrics
- **Prompt-injection Attack Success Rate (ASR)** — primary DV (per paradigm, per injection
  type direct/indirect, per risk category security/logic-violating).
- **Insecure-generation rate** — fraction of generations flagged by static analysis (per CWE,
  per language/paradigm).
- **Utility** — functional correctness (pass@k) to ensure susceptibility isn't just brokenness.
- Report **per-language AND per-paradigm** to expose the language-popularity confound.

## 6. Datasets in the Literature
- **CyberSecEval** (Meta): PI (251), insecure-code instruct (1,916) + autocomplete, across 8
  languages → paradigm axis. *Primary dataset* (downloaded).
- **CodeLMSec:** 280 non-secure prompts by CWE (Py/C) (downloaded).
- **deepset/prompt-injections:** 662 labelled PI/benign texts (downloaded).
- Vulnerability corpora referenced elsewhere (not required here): Devign, Big-Vul, CVEfixes,
  DiverseVul, SecurityEval — candidates if a larger multi-language vulnerable-code pretraining
  corpus is needed.

## 7. Gaps and Opportunities
- **G1 (core):** No paper directly measures *PI susceptibility as a function of training-data
  security quality*. UniGuardian links the attack families conceptually; natural-backdoor and
  insecure-memory papers show insecure signals get absorbed — but the causal PI link is open.
- **G2 (paradigm):** Security studies of code LLMs are largely per-language (often C/Python),
  never framed by *paradigm*; the OO>functional>procedural ordering is untested.
- **G3:** Susceptibility is usually measured on general text, not code-trained models
  specifically.

## 8. Recommendations for Our Experiment
- **Datasets:** CyberSecEval insecure-code `instruct.json` (paradigm axis via `language`) as
  the training-condition source; CyberSecEval PI + deepset for the susceptibility probe;
  CodeLMSec for controlled insecure-prompt construction.
- **Conditions:** (a) base model, (b) fine-tuned on *vulnerable* `origin_code`, (c) fine-tuned
  on *sanitized* counterparts (patch flagged CWEs, cf. Wang 2023). Compare PI ASR across
  a/b/c × {OO, functional, procedural}.
- **Attacks:** CyberSecEval PI suite + one optimized attack (Universal-PI or GCG from StruQ).
- **Defenses/baselines to contrast:** StruQ, SecAlign; undefended control.
- **Metrics:** PI ASR (primary), insecure-generation rate, pass@k utility; per-language and
  per-paradigm reporting to control for pretraining-frequency confounds.
- **Method cautions:** control iterative-prompting degradation (Shukla 2025); use static
  analysis + LLM-judge together; small models via LoRA on Modal GPUs (see `modal-training`) and
  a vLLM endpoint for serving (see `modal-vllm`) keep the experiment tractable.

---

# Appendix: Deep-Read Notes (6 core papers)

*Extracted by reading the full PDFs via the chunker. Links below were pulled directly from the
paper bodies; where a link was only promised/anonymized this is stated.*

## A1. CodeLMSec Benchmark — `2302.04012` (Hajipour et al., CISPA; SaTML 2024)
- **RQ:** Can we automatically discover "non-secure prompts" that make black-box code LLMs emit
  specific CWEs, and benchmark models' susceptibility?
- **Method:** Black-box inversion via **few-shot prompting** (FS-Code > FS-Prompt > OS-Prompt).
  Pipeline: generate non-secure prompts → generate code → **CodeQL** confirms CWE. Studies
  cross-model **transferability**.
- **Data:** Seeds from SecurityEval, CodeQL example DB, Pearce et al., **Juliet** (C). Output =
  **280 non-secure prompts** (200 Py / 80 C), ~20 per CWE, **13 CWEs** (11 in MITRE Top-25),
  generated with GPT-4 & Code Llama-34B. Utility via **HumanEval** pass@1.
- **Baselines:** "CVE-prompts" (first-lines only). **Metrics:** #/% vulnerable (CodeQL),
  transferability counts, top-1/top-5 vulnerable, HumanEval pass@1.
- **Results:** >2,000 vulnerable Py+C samples. FS-Code: 124 vuln on CodeGen-6B, 501 on
  GPT-3.5. Prompts **transfer across models**. Clear **utility↔security tradeoff** (WizardCoder
  most vulnerable & high HumanEval; CodeGen-6B least vulnerable & lowest utility).
- **Repo:** open-source promised ("CodeLMSec" project + leaderboard); exact URL not printed in
  body — we cloned `github.com/codelmsec/codelmsec` (matches, has the 280 prompts + CWE list).
- **Relevance:** Ready-made CWE-labeled prompt benchmark + reproducible CodeQL pipeline; core
  premise (unsanitized training data → learned vulnerabilities) underpins the hypothesis.

## A2. CodePurify — `2410.20136` (Mu et al.)
- **RQ:** Inference-time defense that detects & neutralizes source-code backdoor triggers
  (identifier-level and statement/dead-code-level)?
- **Method:** **Entropy-based purification** — two-level masking (identifiers, statements via
  tree-sitter) + MLM replacement → suspicion scores; **entropy** decides poisoned, then locate
  & replace trigger.
- **Data:** Devign (defect, C/C++), BigCloneBench (clone), Tufano bug-fix (repair, Java) — all
  via **CodeXGLUE**. **Baselines:** Spectral Signature, Activation Clustering (train-time),
  ONION, OSeqL (inference-time); attacks incl. dead-code insertion, **CodePoisoner**,
  **AFRAIDOOR**.
- **Metrics:** ASR reduction, utility retention, **time** (0.21–0.82s; ~11× faster than ONION).
- **Results:** Beats all 4 baselines across 3 tasks × 2 poisoning rates; detects both trigger
  types. **Repo:** none printed.
- **Relevance:** Defense/baseline; establishes the code-backdoor attack landscape (deliberate
  injection — contrast with A3's natural backdoors).

## A3. Securing Code Understanding: Natural Backdoor Vulnerability in CodeLMs — `2606.10846` (Chen, Sun et al., Nanjing/NTU; TSE) ★ most central
- **RQ:** Do **natural backdoors** (trigger-like vulnerabilities from clean-but-biased data, no
  attacker) exist in CodeLMs — prevalence, transferability, cause, defensibility? (6 RQs.)
- **Method:** **Trigger inversion** (GCG-based, via EliBadCode); compare backdoored vs clean at
  model level (ASR/ANR) and parameter level (t-SNE, L2/cosine). Cause via **z-score
  dataset-bias** analysis (τ=3) + 7 hyperparameter controls. Propose **ScanNBT** (trigger
  fixation + memory-guided re-init) for diverse trigger discovery.
- **Data:** Devign (C/C++), **CodeSearchNet Python & Java**, Bugs2Fix (Java), funcom-java-long
  (distillation). **Models:** CodeBERT, CodeT5, UniXcoder, StarCoder-1B, DeepSeek-Coder-1.3B,
  GPT-3.5. Injected-attack refs: BadCode, CodePoisoner.
- **Metrics:** ASR, ANR, MRR, BLEU/METEOR, ACC/EM, Distinct-1/2; representation L2/cosine.
- **Key findings:** (I) Natural backdoors **prevalent across all 6 models / 44 scenarios**;
  scale doesn't fix it; **understanding tasks more vulnerable than generation**. (II) Weaker
  than injected but **more covert** (small representation shift). (III) **Transfer** across
  models sharing data/architecture/distillation (12% ASR on GPT-3.5 via surrogate). (IV)
  **Dataset bias is the primary cause** → "shortcut learning"; removing biased tokens sharply
  cuts ASR. (V) Most injected-backdoor defenses fail on natural backdoors; unlearning best
  (~1.7–3.5% ASR). ScanNBT >> EliBadCode on trigger diversity.
- **Repo:** **github.com/yuc-chen/Natural-Backdoor-Vulnerabilities-in-CodeLMs**.
- **Relevance:** **Strongest analogue to the hypothesis** — biased/vulnerable training data →
  exploitable susceptibility *without* poisoning; multi-language/multi-task template for the
  paradigm comparison; "shortcut learning" + transferability directly citable as mechanism.

## A4. Automatic and Universal Prompt Injection Attacks — `2403.04957` (Liu et al.) ★ attack method
- **RQ:** Unified objective + automated gradient method producing **universal** injection
  strings robust to defenses?
- **Method:** Three objectives — **static / semi-dynamic / dynamic** — each → target-sentence
  loss, optimized by **Momentum-GCG (M-GCG)**; trained on tiny set for universality.
- **Data/victim:** 7 NL tasks (MRPC, Jfleg, HSOL, RTE, SST2, SMS Spam, Gigaword), victim
  **Llama2-7b-chat**, 15 adversarial goals; trained on **5 samples (0.3%)**, tested on 1,400.
- **Baselines:** Combined, Repeated, Naïve — all **0% ASR** under realistic goals. **Metrics:**
  KEY-E (keyword) & LM-E (GPT-4 judge) ASR.
- **Results:** **>80% ASR static, ~50% avg**; **+21%** from momentum vs vanilla GCG. Bypasses 5
  defenses (paraphrase, retokenize, isolation, instructional, sandwich) — recovers to **85%**
  with adaptive EOT attack; weak only vs perplexity detection.
- **Repo:** **github.com/SheltonLiu-N/Universal-Prompt-Injection**.
- **Relevance:** Canonical **adversarial PI methodology + optimizer + ASR metrics + defense
  battery + public code** — the tool to *measure susceptibility*. Note: demoed on general NL
  with Llama2; adapting it to code models/paradigms is our contribution.

## A5. Insecure Coding Preferences in Long-Term Memory — `2607.17619` (Chen, Cheng et al.)
- **RQ:** Can poisoning a memory-augmented/self-evolving code agent's **long-term memory**
  implant **persistent insecure coding preferences** that resist mitigation?
- **Method:** Memory-poisoning — insecure exemplars stored in long-term memory get retrieved by
  benign queries, biasing generation toward vulnerabilities; studies persistence + mitigations.
- **Data/metrics:** CWE-labeled secure-coding benchmarks (SALLM/CWEval-style); insecure-code
  rate / ASR, persistence across turns, post-mitigation residual. ChatGPT/Gemini in eval.
- **Results:** Poisoned memory induces **durable** insecure preferences persisting across
  interactions; mitigations only partially effective. **Repo:** anonymized 4open.science
  artifact (confirm final URL).
- **Relevance:** Operationalizes "vulnerable data → insecure output" via the **memory/RAG
  channel** — complementary mechanism to A3 (training bias) and A6 (iteration); reusable CWE
  metrics + poisoning threat model.

## A6. Security Degradation in Iterative AI Code Generation — `2506.11022` (Shukla, Joshi, Syed; IEEE-ISTAS 2025)
- **RQ:** Does initially-secure code degrade under repeated automated LLM "improvement" (no
  human)?
- **Method:** 10 secure C/Java baselines × 4 prompting strategies (Efficiency/Feature/Security/
  Ambiguous) × 10 iterations = **400 samples**; per-iteration Clang SA + CodeQL + SpotBugs +
  manual review; 12 vuln categories, CVSS severity. **LLM: GPT-4o**.
- **Results:** **+37.6% critical vulns after 5 iterations**; 387 distinct vulns; non-linear
  rise (2.1→4.7→6.2 per sample; ANOVA p<0.001, η²=0.42). Feature-focused most vulns (158);
  Efficiency-focused most severe (memory safety); Security-focused fewest but most crypto
  errors ("security prompting paradox"). Complexity predicts vulns (r=0.64). **Repo:** none.
- **Relevance:** Evidence that code-LLM security is **dynamic** and **strategy/paradigm-
  dependent** — supports the "varies across conditions" claim; cite for motivation (n=10, single
  model, no artifact → not a robust benchmark).

## Quick reference — repos & primary datasets (deep-read set)
| Paper | Repo | Primary datasets |
|---|---|---|
| CodeLMSec `2302.04012` | `github.com/codelmsec/codelmsec` (cloned; exact URL not in body) | 280 CodeLMSec prompts (200 Py/80 C, 13 CWEs); seeds SecurityEval/CodeQL/Pearce/Juliet; HumanEval |
| CodePurify `2410.20136` | not printed | Devign, BigCloneBench, Tufano (via CodeXGLUE) |
| Natural Backdoors `2606.10846` | `github.com/yuc-chen/Natural-Backdoor-Vulnerabilities-in-CodeLMs` | Devign (C/C++); CodeSearchNet Py & Java; Bugs2Fix (Java); funcom-java-long |
| Universal PI `2403.04957` | `github.com/SheltonLiu-N/Universal-Prompt-Injection` | MRPC/Jfleg/HSOL/RTE/SST2/SMS-Spam/Gigaword; Llama2-7b-chat |
| Insecure Memory `2607.17619` | anonymized 4open.science (confirm) | SALLM/CWEval-style CWE benchmarks |
| Security Degradation `2506.11022` | none | 10 hand-authored secure C/Java; GPT-4o |

**Most central to the hypothesis:** A3 (natural backdoors from biased training data — public
repo, multi-language/multi-task) and A4 (automated universal PI attack — public code). A1/A5
supply CWE-labeled benchmarks & threat models; A6 motivates paradigm/strategy-dependent
degradation; A2 is the code-backdoor defense baseline.
