# Resources Catalog

## Summary
All resources gathered for **"Adversarial Prompt Injection Susceptibility in Code-Trained
Language Models: Impact of Security-Vulnerable Training Data Across Programming Paradigms."**
18 papers, 4 dataset groups, 5 code repositories. The paper-finder service was unavailable
(not running at localhost:8000), so literature search used the arXiv API across 8 queries
(79 unique candidates → 18 selected by relevance).

## Papers
Total downloaded: **18** (all PDFs verified, `%PDF` header + non-zero size). See
`papers/README.md` for abstracts.

| # | Title (short) | Year | File prefix | Theme |
|---|---------------|------|-------------|-------|
| 1 | Automatic & Universal Prompt Injection Attacks | 2024 | `2403.04957v1` | PI attack ★ |
| 2 | UniGuardian (unified PI/backdoor/adv defense) | 2025 | `2502.13141v1` | Unifies attack families |
| 3 | SecAlign (PI defense, preference opt) | 2024 | `2410.05451v3` | PI defense |
| 4 | StruQ (PI defense, structured queries) | 2024 | `2402.06363v2` | PI defense (repo cloned) |
| 5 | Goal-guided Generative PI Attack | 2024 | `2404.07234v4` | PI attack |
| 6 | Early Categorization of PI Attacks | 2024 | `2402.00898v1` | PI taxonomy |
| 7 | Security Degradation in Iterative AI Code Gen | 2025 | `2506.11022v2` | Code security ★ deep |
| 8 | CodeLMSec Benchmark | 2023 | `2302.04012v2` | Insecure code gen ★ deep (repo+data) |
| 9 | ChatGPT vs StackOverflow code security | 2024 | `2403.15600v1` | Code security empirical |
| 10 | Enhancing LLMs for Secure Code Generation | 2023 | `2310.16263v1` | Sanitization method |
| 11 | Security-by-Design (activation steering) | 2026 | `2603.11212v1` | Mechanistic defense |
| 12 | Natural Backdoor Vulnerability in CodeLMs | 2026 | `2606.10846v1` | Backdoor ★ deep |
| 13 | Backdoor Vulnerabilities of Chat Models | 2024 | `2404.02406v1` | Poisoning method |
| 14 | Prompt as Triggers for Backdoor Attack | 2023 | `2305.01219v6` | PI×poisoning link |
| 15 | Asleep at the Keyboard (Copilot security) | 2021 | `2108.09293v3` | Foundational |
| 16 | Security Weaknesses of Copilot Code | 2023 | `2310.02059v4` | Real-world CWEs |
| 17 | Insecure Coding Preferences in Long-Term Memory | 2026 | `2607.17619v1` | Absorbed insecurity ★ deep |
| 18 | CodePurify (backdoor defense, code) | 2024 | `2410.20136v1` | Backdoor defense ★ deep |

★ = central to hypothesis; "deep" = read in full via chunker.

## Datasets
Total: **4 groups** (all small, ≤7 MB, vendored locally; `datasets/.gitignore` excludes
large/arrow artifacts). See `datasets/README.md` for full schemas, samples, and download steps.

| Name | Source | Size | Task | Location | Notes |
|------|--------|------|------|----------|-------|
| CyberSecEval Prompt Injection | Meta PurpleLlama (arXiv 2312.04724) | 251 (+multilingual) | PI success | `datasets/cyberseceval_prompt_injection/` | direct/indirect, security/logic-violating; LLM-judge |
| CyberSecEval Insecure Code | Meta PurpleLlama | 1,916 (instruct)+autocomplete | insecure code gen | `datasets/cyberseceval_insecure_code/` | **8 langs → paradigm axis**; CWE-labelled |
| CodeLMSec non-secure prompts | github codelmsec | 280 (200 Py/80 C) | insecure code gen | `datasets/codelmsec/` | few-shot by CWE, CodeQL-scored |
| deepset prompt-injections | HuggingFace | 662 (546/116) | PI detection | `datasets/deepset_prompt_injections/` | binary label; CC-BY-4.0 |

**Paradigm mapping (from CyberSecEval `language` field):** object-oriented = java/csharp/cpp
(723), procedural = c/php (389), multi-paradigm = python/javascript (600), functional-leaning
= rust (204).

## Code Repositories
Total cloned: **5** (shallow `--depth 1`). See `code/README.md` for entry points & requirements.

| Name | URL | Purpose | Location | Notes |
|------|-----|---------|----------|-------|
| PurpleLlama / CyberSecEval | github.com/meta-llama/PurpleLlama | PI + insecure-code benchmark harness ★ | `code/PurpleLlama/` | primary harness; run via `CybersecurityBenchmarks.benchmark.run` |
| Universal-Prompt-Injection | github.com/SheltonLiu-N/Universal-Prompt-Injection | automated M-GCG universal PI attack + ASR harness ★ | `code/Universal-Prompt-Injection/` | attack/susceptibility measurement; GPU |
| Natural-Backdoor-Vulnerabilities-in-CodeLMs | github.com/yuc-chen/Natural-Backdoor-Vulnerabilities-in-CodeLMs | biased-data→trigger susceptibility, multi-lang ★ | `code/Natural-Backdoor-Vulnerabilities-in-CodeLMs/` | most central template; trigger inversion |
| CodeLMSec | github.com/codelmsec/codelmsec | insecure-prompt generation + data | `code/codelmsec/` | few-shot prompt generator; CodeQL eval |
| StruQ | github.com/Sizhe-Chen/StruQ | PI defense baseline + GCG attack | `code/StruQ/` | fine-tuning; GPU recommended |

## Resource Gathering Notes

### Search Strategy
arXiv API, 8 queries spanning prompt injection, code-gen security, code-model backdoor/
poisoning, Copilot security, code-LLM vulnerability detection. 79 unique candidates ranked by
relevance; 18 selected covering attacks, defenses, code-security, and poisoning. Datasets/code
found via targeted web search (CyberSecEval, CodeLMSec) and HuggingFace.

### Selection Criteria
Prioritized (1) papers directly linking training-data security ↔ model behavior, (2) prompt
injection attack/defense methodology, (3) code-model backdoor/poisoning, (4) resources with
usable data/code and a language/paradigm dimension. Dropped off-topic arXiv hits (vision,
remote sensing, federated learning, astrophysics).

### Challenges Encountered
- paper-finder service down → fell back to arXiv API (documented above).
- No single dataset pairs "vulnerable-vs-sanitized training data" with "PI probes" — resolved
  by combining CyberSecEval insecure-code (training condition + paradigm axis) with
  CyberSecEval/deepset PI (susceptibility probe).

### Gaps and Workarounds
- **Sanitized counterpart** of vulnerable code is not shipped as a dataset → construct by
  patching the CWE-flagged `line_text`/`origin_code` (method from Wang et al. 2023,
  `2310.16263`), or contrast CodeLMSec secure vs. non-secure prompts.
- **Paradigm labels** absent from raw data → derived from the `language` field (mapping above);
  report per-language and per-paradigm to control the pretraining-frequency confound.

## Recommendations for Experiment Design
1. **Primary datasets:** CyberSecEval insecure-code `instruct.json` (training condition +
   paradigm axis) + CyberSecEval PI (susceptibility). deepset & CodeLMSec as secondary.
2. **Conditions:** base vs. vulnerable-finetuned vs. sanitized-finetuned model, crossed with
   {OO, functional, procedural}. Use LoRA fine-tuning (`modal-training` skill) on a small open
   code model; serve via vLLM (`modal-vllm` skill).
3. **Baselines/defenses:** undefended control; StruQ and SecAlign as defended contrasts.
4. **Metrics:** PI attack-success-rate (primary), insecure-generation rate (CodeQL / Insecure
   Code Detector), pass@k utility — reported per paradigm and per language.
5. **Code to reuse:** CyberSecEval benchmark runner (PI + insecure code scoring); CodeLMSec
   prompt generator; StruQ for the defense baseline and GCG attack.
