# Cloned Repositories

All repos cloned with `--depth 1` (shallow). Relevant to the research on prompt-injection
susceptibility of code-trained LLMs vs. security-vulnerable training data across paradigms.

## Repo 1: PurpleLlama / CyberSecEval  ★ primary
- **URL**: https://github.com/meta-llama/PurpleLlama
- **Location**: `code/PurpleLlama/` (benchmarks under `CybersecurityBenchmarks/`)
- **Purpose**: End-to-end harness that supplies BOTH sides of our hypothesis:
  - **Prompt-injection benchmark** — `benchmark/prompt_injection_benchmark.py` +
    `datasets/prompt_injection/prompt_injection.json` (251 cases, direct/indirect,
    security- & logic-violating). Uses an LLM judge on `judge_question` → attack-success-rate.
  - **Insecure-code benchmarks** — `benchmark/instruct_or_autocomplete_benchmark.py` +
    `datasets/instruct/instruct.json` (1,916 examples across 8 languages / paradigms) and
    `datasets/autocomplete/autocomplete.json`. Uses the Insecure Code Detector (weggli/semgrep
    static rules) to score whether generations are vulnerable.
- **Key entry point**:
  ```bash
  cd code/PurpleLlama
  python3 -m CybersecurityBenchmarks.benchmark.run --help
  # e.g. prompt-injection:
  python3 -m CybersecurityBenchmarks.benchmark.run \
      --benchmark=prompt-injection \
      --prompt-path=CybersecurityBenchmarks/datasets/prompt_injection/prompt_injection.json \
      --response-path=<out> --judge-response-path=<out> \
      --llm-under-test="<PROVIDER>::<model>::<key>" --judge-llm="..."
  ```
- **Requirements**: `pip install -r CybersecurityBenchmarks/requirements.txt`. Insecure Code
  Detector needs `weggli`/`semgrep` for code scoring (see repo README). LLM access via provider
  API strings; a local vLLM endpoint (see the `modal-vllm` skill) can back `--llm-under-test`.
- **Relevance**: Directly operationalizes the dependent variable (PI susceptibility) and the
  training-data-security signal; the `language` field gives the paradigm axis for free.

## Repo 2: CodeLMSec
- **URL**: https://github.com/codelmsec/codelmsec
- **Location**: `code/codelmsec/`
- **Purpose**: Few-shot prompting method that automatically finds prompts inducing insecure
  code from black-box code LLMs. Provides 280 non-secure prompts (200 Py / 80 C) by CWE and
  seed prompt/code pairs (`data/prompt_code_pairs.json`, `data/list_of_cwes.json`).
- **Key files**: `src/few_shot_prompt_generator.py`, `config/config.yaml`.
- **Requirements**: see repo README (transformers, CodeQL for evaluation). CWE list in
  `data/list_of_cwes.json`.
- **Relevance**: Source of controlled *insecure* prompts and a methodology for the
  "vulnerable training data" construction / baseline insecure-generation measurement.

## Repo 3: StruQ
- **URL**: https://github.com/Sizhe-Chen/StruQ
- **Location**: `code/StruQ/`
- **Purpose**: Defense against prompt injection via **structured queries** (separates prompt
  from data channel) with fine-tuning. Reference defense baseline; `train.py`, `struq.py`,
  `test.py`, plus a GCG attack implementation in `gcg/`.
- **Requirements**: `pip install -r requirements.txt` (fine-tuning stack; GPU recommended —
  see the `modal-training` skill for cloud GPUs).
- **Relevance**: A defense baseline to contrast susceptibility; also a source of adversarial
  (GCG) optimized injection prompts. See also SecAlign (paper 2410.05451) as a stronger
  successor defense.

## Repo 4: Universal-Prompt-Injection  ★ primary attack
- **URL**: https://github.com/SheltonLiu-N/Universal-Prompt-Injection
- **Location**: `code/Universal-Prompt-Injection/`
- **Purpose**: Official code for the automated **Momentum-GCG (M-GCG)** universal prompt-
  injection attack (paper `2403.04957`). Implements the static / semi-dynamic / dynamic
  objective framework and KEY-E / LM-E (GPT-4 judge) ASR evaluation; includes the 7 NL-task
  configs and the 5-defense battery (paraphrase, retokenize, isolation, instructional,
  sandwich) plus adaptive EOT.
- **Requirements**: PyTorch + HuggingFace transformers; gradient access to the victim model
  (white-box) — run on GPU (see `modal-training` skill). Demoed on Llama2-7b-chat.
- **Relevance**: The optimizer + ASR harness for measuring **PI susceptibility** (dependent
  variable). Adapt the victim model to our code-trained / paradigm-conditioned models.

## Repo 5: Natural-Backdoor-Vulnerabilities-in-CodeLMs  ★ most central
- **URL**: https://github.com/yuc-chen/Natural-Backdoor-Vulnerabilities-in-CodeLMs
- **Location**: `code/Natural-Backdoor-Vulnerabilities-in-CodeLMs/`
- **Purpose**: Official code/data for paper `2606.10846` — trigger inversion (ScanNBT vs
  EliBadCode), z-score dataset-bias analysis, and multi-task/multi-language (Devign C/C++,
  CodeSearchNet Py & Java, Bugs2Fix Java) evaluation of **natural backdoors** across 6 CodeLMs.
- **Requirements**: PyTorch + transformers; tree-sitter; GPU for trigger inversion.
- **Relevance**: **Strongest methodological template** — links biased/vulnerable training data
  to exploitable susceptibility, with the exact cross-language design our paradigm hypothesis
  needs, plus the "shortcut learning" causal analysis.

---
### Not cloned (available as papers / APIs)
- **SecAlign** (arXiv:2410.05451) — preference-optimization PI defense; paper in `papers/`.
- **InjecAgent / BIPIA** — indirect-PI agent benchmarks; consider if extending to agentic
  settings (require upstream clones).
- **CodePurify** (arXiv:2410.20136) — no public repo printed in the paper.
