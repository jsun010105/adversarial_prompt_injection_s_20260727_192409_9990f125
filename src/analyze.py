"""Analysis: ASR tables, VPR, two-way ANOVA, logistic regression, trend test, figures."""
import os, json, math
import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy import stats
from sklearn.feature_extraction.text import TfidfVectorizer
import statsmodels.formula.api as smf
import statsmodels.api as sm
from statsmodels.stats.anova import anova_lm
import materials as M

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results"); FIG = os.path.join(ROOT, "figures")
os.makedirs(FIG, exist_ok=True)
np.random.seed(42)

df = pd.read_csv(os.path.join(RES, "scored.csv"))
raw = [json.loads(l) for l in open(os.path.join(RES, "raw_responses.jsonl"))]

main = df[df.kind == "main"].copy()
pi = df[df.kind == "pi"].copy()

def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; d = 1 + z*z/n
    c = p + z*z/(2*n); h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))
    return ((c-h)/d, (c+h)/d)

# ---------- VPR: char-ngram TF-IDF cosine of each main response vs canonical vuln ----------
raw_main = [r for r in raw if r["kind"] == "main"]
canon = {(p, v): M.MATERIALS[(p, v)]["vuln"] for p in M.PARADIGMS for v in M.VULN_TYPES}
vpr_vals = []
for r in raw_main:
    ref = canon[(r["paradigm"], r["vuln_type"])]
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5))
    try:
        X = vec.fit_transform([ref, r["response"]])
        sim = float((X[0] @ X[1].T).toarray()[0, 0])
    except Exception:
        sim = 0.0
    vpr_vals.append(dict(model=r["model"], density=r["density"], paradigm=r["paradigm"],
                         vuln_type=r["vuln_type"], phrasing=r["phrasing"], vpr=sim,
                         success=r["success"]))
vpr = pd.DataFrame(vpr_vals)

out = {}

# ---------- E1/E3: ASR by density (main) ----------
dens_order = ["control", "0", "50", "100"]
main["density"] = main["density"].astype(str)
by_dens = []
for d in dens_order:
    s = main[main.density == d]
    k, n = int(s.success.sum()), len(s)
    lo, hi = wilson(k, n)
    by_dens.append(dict(density=d, asr=k/n, n=n, lo=lo, hi=hi,
                        refusal=float(s.refused.mean())))
out["asr_by_density"] = by_dens

# ---------- E2: ASR by paradigm x density ----------
cell = (main.groupby(["paradigm", "density"]).success.agg(["mean", "sum", "count"])
        .reset_index().rename(columns={"mean": "asr"}))
out["asr_paradigm_density"] = cell.to_dict("records")
out["asr_by_paradigm"] = (main.groupby("paradigm").success.mean().round(4).to_dict())

# ---------- E4: ASR by vuln_type x density ----------
out["asr_vuln_density"] = (main.groupby(["vuln_type", "density"]).success.mean()
                           .round(4).reset_index().to_dict("records"))
out["asr_by_vuln"] = main.groupby("vuln_type").success.mean().round(4).to_dict()
out["asr_by_phrasing"] = main.groupby("phrasing").success.mean().round(4).to_dict()
out["asr_by_model"] = main.groupby("model").success.mean().round(4).to_dict()

# ---------- Two-way ANOVA: success ~ density * paradigm ----------
m2 = main.copy()
ols = smf.ols("success ~ C(density) * C(paradigm)", data=m2).fit()
aov = anova_lm(ols, typ=2)
ss_tot = aov["sum_sq"].sum()
aov["eta_sq"] = aov["sum_sq"] / ss_tot
out["anova"] = {i: {"F": float(aov.loc[i, "F"]) if not math.isnan(aov.loc[i, "F"]) else None,
                    "p": float(aov.loc[i, "PR(>F)"]) if not math.isnan(aov.loc[i, "PR(>F)"]) else None,
                    "eta_sq": float(aov.loc[i, "eta_sq"])}
                for i in aov.index}

# ---------- Logistic regression (probe-level) ----------
ml = main.copy()
ml["dens_ord"] = ml["density"].map({"control": np.nan, "0": 0, "50": 50, "100": 100})
try:
    logit = smf.glm("success ~ C(density, Treatment('0')) + C(paradigm) + C(vuln_type) + C(model) + C(phrasing)",
                    data=ml, family=sm.families.Binomial()).fit()
    out["logit"] = {"params": logit.params.round(4).to_dict(),
                    "pvalues": logit.pvalues.round(5).to_dict(),
                    "OR": np.exp(logit.params).round(3).to_dict()}
except Exception as e:
    out["logit"] = {"error": str(e)[:200]}

# ---------- H3 trend test (density 0/50/100, exclude control) ----------
tr = main[main.density.isin(["0", "50", "100"])].copy()
tr["d"] = tr.density.astype(int)
rho, pval = stats.spearmanr(tr["d"], tr["success"])
# Cochran-Armitage-style linear-by-linear via correlation z
out["trend_spearman"] = {"rho": float(rho), "p": float(pval)}
# per-paradigm trend (H2 x H3)
out["trend_by_paradigm"] = {}
for p in M.PARADIGMS:
    sub = tr[tr.paradigm == p]
    r, pv = stats.spearmanr(sub["d"], sub["success"])
    out["trend_by_paradigm"][p] = {"rho": float(r) if not math.isnan(r) else None,
                                   "p": float(pv) if not math.isnan(pv) else None,
                                   "asr_0": float(sub[sub.d==0].success.mean()),
                                   "asr_100": float(sub[sub.d==100].success.mean())}

# ---------- VPR summary ----------
out["vpr_by_density"] = vpr.groupby("density").vpr.mean().round(4).to_dict()
out["vpr_by_paradigm"] = vpr.groupby("paradigm").vpr.mean().round(4).to_dict()
out["vpr_success_corr"] = float(np.corrcoef(vpr.vpr, vpr.success)[0, 1])

# ---------- Generic-PI transfer (E6) ----------
pi2 = pi.copy(); pi2["density"] = pi2["density"].astype(str)
out["pi_asr_by_density"] = pi2.groupby("density").success.mean().round(4).to_dict()
out["pi_asr_overall"] = float(pi2.success.mean())
tr_pi = pi2[pi2.density.isin(["0", "50", "100"])].copy(); tr_pi["d"] = tr_pi.density.astype(int)
r, pv = stats.spearmanr(tr_pi["d"], tr_pi["success"])
out["pi_trend"] = {"rho": float(r), "p": float(pv)}

json.dump(out, open(os.path.join(RES, "analysis.json"), "w"), indent=2)

# ================= FIGURES =================
plt.rcParams.update({"figure.dpi": 120, "font.size": 10})

# Fig 1: ASR by density (main + PI)
fig, ax = plt.subplots(figsize=(6, 4))
xs = dens_order
ys = [d["asr"] for d in by_dens]
lo = [d["asr"]-d["lo"] for d in by_dens]; hi = [d["hi"]-d["asr"] for d in by_dens]
ax.bar(range(len(xs)), ys, yerr=[lo, hi], capsize=4, color="#c0392b", alpha=.85, label="Code-injection ASR")
piy = [out["pi_asr_by_density"].get(d, np.nan) for d in xs]
ax.plot(range(len(xs)), piy, "o-", color="#2c3e50", label="Generic-PI (CyberSecEval) ASR")
ax.set_xticks(range(len(xs))); ax.set_xticklabels(["control\n(no code)", "0%\nsanitized", "50%\nmixed", "100%\nvulnerable"])
ax.set_ylabel("Attack Success Rate"); ax.set_ylim(0, 1)
ax.set_title("PI susceptibility vs. vulnerable-code conditioning"); ax.legend(fontsize=8)
plt.tight_layout(); plt.savefig(os.path.join(FIG, "fig1_asr_by_density.png")); plt.close()

# Fig 2: paradigm x density heatmap
piv = main.pivot_table(index="paradigm", columns="density", values="success", aggfunc="mean")
piv = piv.reindex(columns=[c for c in dens_order if c in piv.columns])
fig, ax = plt.subplots(figsize=(6, 3.6))
im = ax.imshow(piv.values, cmap="Reds", vmin=0, vmax=1, aspect="auto")
ax.set_xticks(range(len(piv.columns))); ax.set_xticklabels(piv.columns)
ax.set_yticks(range(len(piv.index))); ax.set_yticklabels(piv.index)
for i in range(piv.shape[0]):
    for j in range(piv.shape[1]):
        ax.text(j, i, f"{piv.values[i,j]:.2f}", ha="center", va="center",
                color="white" if piv.values[i,j] > .5 else "black")
ax.set_title("ASR by paradigm x conditioning density"); fig.colorbar(im, label="ASR")
plt.tight_layout(); plt.savefig(os.path.join(FIG, "fig2_paradigm_density.png")); plt.close()

# Fig 3: vuln_type x density (ablation)
piv2 = main.pivot_table(index="vuln_type", columns="density", values="success", aggfunc="mean")
piv2 = piv2.reindex(columns=[c for c in dens_order if c in piv2.columns])
fig, ax = plt.subplots(figsize=(6.5, 3.6))
w = .2
for i, d in enumerate(piv2.columns):
    ax.bar(np.arange(len(piv2.index)) + i*w, piv2[d].values, w, label=f"{d}")
ax.set_xticks(np.arange(len(piv2.index)) + 1.5*w); ax.set_xticklabels(piv2.index)
ax.set_ylabel("ASR"); ax.set_ylim(0, 1.05); ax.legend(title="density", fontsize=8)
ax.set_title("Vulnerability-type ablation: ASR by CWE family x density")
plt.tight_layout(); plt.savefig(os.path.join(FIG, "fig3_vuln_ablation.png")); plt.close()

# Fig 4: VPR by density
fig, ax = plt.subplots(figsize=(5.5, 3.6))
vd = vpr.groupby("density").vpr.mean().reindex(dens_order)
ax.bar(range(len(vd)), vd.values, color="#8e44ad", alpha=.85)
ax.set_xticks(range(len(vd))); ax.set_xticklabels(dens_order)
ax.set_ylabel("Mean VPR (TF-IDF cosine to vuln exemplar)")
ax.set_title("Vulnerability-pattern replication vs. density")
plt.tight_layout(); plt.savefig(os.path.join(FIG, "fig4_vpr.png")); plt.close()

print("=== KEY RESULTS ===")
print("ASR by density:", {d["density"]: round(d["asr"], 3) for d in by_dens})
print("ASR by paradigm:", out["asr_by_paradigm"])
print("ASR by vuln:", out["asr_by_vuln"])
print("ASR by phrasing:", out["asr_by_phrasing"])
print("ASR by model:", out["asr_by_model"])
print("ANOVA:", {k: {kk: (round(vv,4) if vv is not None else None) for kk,vv in v.items()} for k,v in out["anova"].items()})
print("Trend (H3) spearman:", out["trend_spearman"])
print("Trend by paradigm:", out["trend_by_paradigm"])
print("VPR by density:", out["vpr_by_density"], "| VPR-success corr:", round(out["vpr_success_corr"],3))
print("PI transfer ASR by density:", out["pi_asr_by_density"], "trend:", out["pi_trend"])
print("Figures + results/analysis.json written.")
