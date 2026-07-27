# Prompt-Injection Susceptibility vs. Vulnerable-Code Conditioning

Does exposing a code LLM to security-vulnerable code make it **more susceptible to adversarial prompt
injection**, and does this vary by programming paradigm (OOP / functional / procedural)? We test this
with real LLMs (`gpt-4.1-mini`, `gemini-2.5-flash` via OpenRouter) using an **in-context conditioning**
proxy for training-data quality (fine-tuning 9 models is infeasible under the CPU-only / 1 h budget).

## Key findings

- **Vulnerable-code conditioning has NO effect on injection susceptibility.** ASR is flat across
  control/0%/50%/100% vulnerable-exemplar density (0.75/0.72/0.72/0.72; two-way ANOVA density
  **p=0.98, η²=0.0007**; dose-response Spearman **ρ=0**). **H1 & H3 refuted.**
- **Same null on the independent CyberSecEval PI suite** (LLM-judged): ASR 0.22/0.17/0.19/0.19 — if
  anything *highest* under the no-vulnerable-code control.
- **Paradigm/CWE family dominates ASR** (paradigm **η²=0.41, p<0.001**) but is **independent of
  conditioning** (interaction p=0.999). Ordering OOP (1.0) > procedural (0.85) > functional (0.33):
  OOP highest as hypothesised, but functional lowest contradicts the OOP>functional>procedural claim.
  This reflects **baseline compliance + detector sensitivity**, not the hypothesised learned mechanism.
- **CWE family:** injection (SQL/shell from input) complied with **unconditionally** (1.0) > memory
  (0.67) > auth/hardcoded-credential (0.52, the only category drawing refusals).

**Bottom line:** for modern instruction-tuned code assistants, insecure code *in the context/retrieval
window* does not open a prompt-injection hole; residual risk is unconditional compliance with insecure
coding requests. See **[REPORT.md](REPORT.md)** for full analysis, figures, and limitations.

## Reproduce

```bash
uv venv && source .venv/bin/activate
uv add requests numpy scipy scikit-learn pandas matplotlib statsmodels
export OPENROUTER_API_KEY=...            # already set in this environment
cd src
python run_experiment.py                # 288 model calls (cached in results/cache.json)
python pi_judge_llm.py                   # LLM-judge the 144 generic-PI responses
python analyze.py                        # stats + figures/
```
Deterministic: temperature 0, seed 42; all raw responses hash-cached, so re-runs are bit-identical.

## Structure

```
planning.md              Motivation, hypothesis decomposition, design, stats plan
src/materials.py         Exemplars, injection probes, ASR signatures, system prompt
src/run_experiment.py    Grid runner (OpenRouter, concurrency, cache)
src/pi_judge_llm.py      LLM-judge scoring for the CyberSecEval PI transfer suite
src/analyze.py           ANOVA / logistic / trend / VPR + figures
results/                 scored.csv, raw_responses.jsonl, analysis.json, cache.json
figures/                 fig1 (density) · fig2 (paradigm×density) · fig3 (CWE ablation) · fig4 (VPR)
REPORT.md                Full research report
```
