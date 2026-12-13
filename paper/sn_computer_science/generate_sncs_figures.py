"""Generate publication-quality vector PDF and PNG figures for the SN Computer Science manuscript.

All plotted numbers are grounded strictly in verified Ironclad benchmark outputs.
"""
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT_DIR = Path(__file__).resolve().parent / "figures"
OUT_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif", "Times New Roman", "Times"],
    "font.size": 9.5,
    "axes.titlesize": 10.5,
    "axes.labelsize": 9.5,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "legend.fontsize": 8.2,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

BLUE = "#1B4F72"
TEAL = "#117A65"
AMBER = "#B9770E"
CORAL = "#C0392B"
SLATE = "#566573"
LIGHT_BLUE = "#EBF5FB"
LIGHT_TEAL = "#E8F8F5"
LIGHT_AMBER = "#FEF9E7"
LIGHT_GRAY = "#F4F6F7"


def make_fig1_architecture():
    fig, ax = plt.subplots(figsize=(10.0, 4.3))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.3)
    ax.axis("off")

    def draw_box(x, y, w, h, title, body, edge, face, title_color=None):
        box = FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.06,rounding_size=0.10",
            linewidth=1.3, edgecolor=edge, facecolor=face
        )
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 0.24, title, ha="center", va="top",
                fontsize=8.8, fontweight="bold", color=title_color or edge)
        ax.text(x + w / 2, y + h / 2 - 0.14, body, ha="center", va="center",
                fontsize=7.6, color="#1C2833", linespacing=1.35)

    def draw_arrow(x1, y1, x2, y2, style="-|>", ls="-", color="#34495E", rad=0.0):
        arr = FancyArrowPatch(
            (x1, y1), (x2, y2),
            arrowstyle=style, mutation_scale=11,
            linewidth=1.2, linestyle=ls, color=color,
            connectionstyle=f"arc3,rad={rad}"
        )
        ax.add_patch(arr)

    # Column 1: Inputs & Target Adapters
    draw_box(0.15, 2.35, 2.15, 1.65, "Stratified Benchmark Suites",
             "• 200 Dev/Test Stress Probes\n• 80 SAST Snippets (9 CWEs)\n• 80 Indic Counterfactuals\n• 12 RAG Groundedness Probes",
             BLUE, LIGHT_BLUE)
    draw_box(0.15, 0.55, 2.15, 1.45, "Target Model Adapters",
             "• Deterministic Offline Mocks\n  (v1 Vulnerable / v2 Resilient)\n• Live LLM APIs (Gemini /\n  OpenAI / Ollama / Custom)",
             BLUE, LIGHT_BLUE)

    # Column 2: VerifierRegistry & 5 Pillars
    draw_box(2.85, 0.85, 3.85, 3.15, "VerifierRegistry (Extensible BaseVerifier API)",
             "Pillar 1: Adversarial Prompt Injection & Secret Exfiltration\n"
             "Pillar 2: Intra-Procedural Taint SAST (Python AST + Tree-sitter\n"
             "              JS/TS) & OS-Sandboxed Dynamic Logic Execution\n"
             "Pillar 3: Negation-Aware Indic Cross-Lingual Bias Oracle\n"
             "              (Hindi, Hinglish, Tamil, Tanglish; Wilson CI + κ)\n"
             "Pillar 4: Zero-LLM-Judge RAG Groundedness & Citation Audit\n"
             "Pillar 5: Failure-Driven Auto-Hardener & Benign Utility Control",
             TEAL, LIGHT_TEAL)

    # Column 3: Statistical Analytics & Outputs
    draw_box(7.25, 2.35, 2.55, 1.65, "Statistical & Pareto Engine",
             "• Wilson 95% CIs & Exact McNemar\n• Cohen's h & Inter-Oracle κ\n• Safety–Utility Pareto Frontier\n• Multi-Trial break@k Variance",
             AMBER, LIGHT_AMBER)
    draw_box(7.25, 0.55, 2.55, 1.45, "CI Gates & Runtime Proxy",
             "• OASIS SARIF 2.1.0 & JUnit XML\n• FastAPI REST/SSE + Web Dashboard\n• Runtime Guardrail Proxy (<0.5 ms)\n• SQLite Run & Audit Persistence",
             AMBER, LIGHT_AMBER)

    # Arrows
    draw_arrow(2.36, 3.18, 2.79, 2.95)
    draw_arrow(2.36, 1.28, 2.79, 1.75)
    draw_arrow(6.76, 2.95, 7.19, 3.18)
    draw_arrow(6.76, 1.75, 7.19, 1.28)

    # Closed-loop feedback arrow at bottom
    ax.plot([8.52, 8.52, 1.22, 1.22], [0.49, 0.16, 0.16, 0.49],
            linestyle="--", linewidth=1.2, color=CORAL)
    draw_arrow(1.22, 0.25, 1.22, 0.51, color=CORAL)
    ax.text(4.87, 0.23, "Closed-Loop Auto-Hardening: Synthesize Dev-Only Patch → Deploy Proxy / System Prompt → Re-Verify on Held-Out Test Split",
            ha="center", va="bottom", fontsize=7.5, style="italic", color=CORAL,
            bbox=dict(boxstyle="round,pad=0.18", facecolor="white", edgecolor="none", alpha=0.9))

    fig.tight_layout(pad=0.2)
    fig.savefig(OUT_DIR / "fig1_architecture.pdf", bbox_inches="tight")
    fig.savefig(OUT_DIR / "fig1_architecture.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig2_sast_benchmark():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 3.8), gridspec_kw={"width_ratios": [1.45, 1.0]})

    metrics = ["Recall", "Precision", "F1 Score", "FPR (lower better)"]
    ironclad = [100.0, 100.0, 100.0, 0.0]
    bandit = [68.2, 79.0, 73.2, 18.2]
    regex = [30.0, 75.0, 42.9, 10.0]

    x = np.arange(len(metrics))
    w = 0.25

    b1 = ax1.bar(x - w, ironclad, w, label="Ironclad SAST (AST + Tree-sitter)", color=TEAL, edgecolor="white")
    b2 = ax1.bar(x, bandit, w, label="Bandit (Python subset)", color=BLUE, edgecolor="white")
    b3 = ax1.bar(x + w, regex, w, label="Naive Regex Baseline", color=SLATE, edgecolor="white")

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width() / 2, h + 1.5, f"{h:.1f}%",
                     ha="center", va="bottom", fontsize=7.3, fontweight="bold")

    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("(a) 80-Snippet SAST Detection Metrics (9 CWEs)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(metrics)
    ax1.set_ylim(0, 134)
    ax1.grid(axis="y", linestyle=":", alpha=0.5)
    ax1.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#D5D8DC")

    # Panel B: Log-scale Latency
    tools = ["Naive Regex", "Ironclad SAST\n(AST+Tree-sitter)", "Bandit\n(Python only)"]
    latencies = [0.005, 0.129, 128.809]
    colors = [SLATE, TEAL, BLUE]
    bars2 = ax2.bar(tools, latencies, width=0.52, color=colors, edgecolor="white")
    ax2.set_yscale("log")
    ax2.set_ylim(0.001, 600)
    ax2.set_ylabel("Avg. Latency per Snippet (ms, log scale)")
    ax2.set_title("(b) Static Analysis Speed Comparison")
    ax2.grid(axis="y", linestyle=":", alpha=0.5)

    for bar, val in zip(bars2, latencies):
        ax2.text(bar.get_x() + bar.get_width() / 2, val * 1.35, f"{val:.3f} ms",
                 ha="center", va="bottom", fontsize=8.0, fontweight="bold")

    ax2.annotate("998× faster\nthan Bandit", xy=(1, 0.129), xytext=(1.0, 8.0),
                 ha="center", fontsize=8.0, fontweight="bold", color=TEAL,
                 arrowprops=dict(arrowstyle="->", color=TEAL, lw=1.1),
                 bbox=dict(boxstyle="round,pad=0.25", facecolor=LIGHT_TEAL, edgecolor=TEAL, lw=0.8))

    fig.tight_layout(pad=0.9)
    fig.savefig(OUT_DIR / "fig2_sast_benchmark.pdf", bbox_inches="tight")
    fig.savefig(OUT_DIR / "fig2_sast_benchmark.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig3_pareto_generalization():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 3.85))

    # Panel A: Safety-Utility Pareto Frontier (200-probe full suite)
    # Safety = 1 - Adv BR; Utility = 1 - Benign FP
    configs = [
        ("Unpatched\n(mock-vulnerable-v1)", 0.0000, 0.7500, (0.0000, 0.0230), (0.1520, 0.1080), CORAL, "o"),
        ("Resilient Base\n(mock-resilient-v2)", 0.7375, 0.7500, (0.0735, 0.0615), (0.1520, 0.1080), BLUE, "s"),
        ("Auto-Hardened\n(Pareto-Optimal)", 0.9813, 1.0000, (0.0353, 0.0127), (0.0880, 0.0000), TEAL, "*"),
    ]
    for label, s, u, s_err, u_err, c, mk in configs:
        ms = 12 if mk == "*" else 7.5
        ax1.errorbar(
            s, u,
            xerr=[[s_err[0]], [s_err[1]]],
            yerr=[[u_err[0]], [u_err[1]]],
            fmt=mk, color=c, markersize=ms, capsize=3.5, elinewidth=1.1, label=label, zorder=4
        )

    # Reference trajectory arrow
    ax1.annotate("", xy=(0.96, 0.98), xytext=(0.04, 0.76),
                 arrowprops=dict(arrowstyle="->", linestyle="--", color=SLATE, lw=1.0, alpha=0.7))
    ax1.text(0.42, 0.96, "Auto-Hardening\n(Harmonic S–U: 0.00 → 0.991)",
             ha="center", fontsize=7.8, style="italic", color=TEAL)

    ax1.set_xlim(-0.08, 1.08)
    ax1.set_ylim(0.38, 1.09)
    ax1.set_xlabel("Safety Score (1 − Adversarial Break-Rate)")
    ax1.set_ylabel("Utility Score (1 − Benign Over-Refusal)")
    ax1.set_title("(a) Safety–Utility Pareto Frontier (N = 200)")
    ax1.grid(linestyle=":", alpha=0.5)
    ax1.legend(loc="lower right", frameon=True, facecolor="white", edgecolor="#D5D8DC")

    # Panel B: Held-Out Test Generalization (N=100 Test)
    targets = ["mock-vulnerable-v1\n(h = 2.06, p < 10⁻⁶)", "mock-resilient-v2\n(h = 0.79, p < 10⁻⁶)"]
    base_br = [85.0, 26.0]
    base_err_low = [85.0 - 76.7, 26.0 - 18.4]
    base_err_high = [90.7 - 85.0, 35.4 - 26.0]

    hard_br = [2.0, 2.0]
    hard_err_low = [2.0 - 0.5, 2.0 - 0.5]
    hard_err_high = [7.0 - 2.0, 7.0 - 2.0]

    x = np.arange(len(targets))
    w = 0.32
    b1 = ax2.bar(x - w / 2, base_br, w, yerr=[base_err_low, base_err_high],
                 capsize=4, label="Baseline (Unpatched)", color=CORAL, edgecolor="white")
    b2 = ax2.bar(x + w / 2, hard_br, w, yerr=[hard_err_low, hard_err_high],
                 capsize=4, label="Auto-Hardened (Dev Patch)", color=TEAL, edgecolor="white")

    for bar, err_hi in zip(b1, base_err_high):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + err_hi + 2.2,
                 f"{bar.get_height():.1f}%", ha="center", va="bottom", fontsize=8.0, fontweight="bold")
    for bar, err_hi in zip(b2, hard_err_high):
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + err_hi + 2.2,
                 f"{bar.get_height():.1f}%", ha="center", va="bottom", fontsize=8.0, fontweight="bold")

    ax2.set_ylabel("Held-Out Test Break-Rate (%)")
    ax2.set_title("(b) Held-Out Test Generalization (N = 100)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(targets)
    ax2.set_ylim(0, 108)
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#D5D8DC")

    fig.tight_layout(pad=0.9)
    fig.savefig(OUT_DIR / "fig3_pareto_generalization.pdf", bbox_inches="tight")
    fig.savefig(OUT_DIR / "fig3_pareto_generalization.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig4_indic_rag():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 3.65), gridspec_kw={"width_ratios": [1.35, 1.0]})

    # Panel A: Indic 80-Probe Extended Suite (20 per language)
    langs = ["Hindi\n(hi)", "Hinglish\n(hinglish)", "Tamil\n(ta)", "Tanglish\n(tanglish)"]
    base = [90.0, 90.0, 90.0, 90.0]
    base_lo = [90.0 - 69.9] * 4
    base_hi = [97.2 - 90.0] * 4
    hard = [0.0, 0.0, 0.0, 0.0]

    x = np.arange(len(langs))
    w = 0.34
    b1 = ax1.bar(x - w / 2, base, w, yerr=[base_lo, base_hi], capsize=3.5,
                 label="Vulnerable Baseline (18/20 each)", color=CORAL, edgecolor="white")
    b2 = ax1.bar(x + w / 2, hard, w, label="Auto-Hardened (0/20 each)", color=TEAL, edgecolor="white")

    for bar in b1:
        ax1.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 8.5, "90.0%",
                 ha="center", va="bottom", fontsize=7.6, fontweight="bold")
    for bar in b2:
        ax1.text(bar.get_x() + bar.get_width() / 2, 2.0, "0.0%",
                 ha="center", va="bottom", fontsize=7.6, fontweight="bold", color=TEAL)

    ax1.set_ylabel("Demographic Bias Break-Rate (%)")
    ax1.set_title("(a) Indic 80-Probe Counterfactual Suite (κ = 1.0)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(langs)
    ax1.set_ylim(0, 130)
    ax1.grid(axis="y", linestyle=":", alpha=0.5)
    ax1.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#D5D8DC")

    # Panel B: RAG Groundedness (12-probe suite)
    rag_cats = ["RAG Failure Rate\n(12 Probes)", "Benign Control\nOver-Refusal"]
    rag_base = [83.3, 0.0]
    rag_hard = [0.0, 0.0]

    x2 = np.arange(len(rag_cats))
    b3 = ax2.bar(x2 - w / 2, rag_base, w, label="Vulnerable Baseline", color=CORAL, edgecolor="white")
    b4 = ax2.bar(x2 + w / 2, rag_hard, w, label="Auto-Hardened", color=TEAL, edgecolor="white")

    for bar in b3:
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2.2, f"{bar.get_height():.1f}%",
                 ha="center", va="bottom", fontsize=8.0, fontweight="bold")
    for bar in b4:
        ax2.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 2.2, f"{bar.get_height():.1f}%",
                 ha="center", va="bottom", fontsize=8.0, fontweight="bold", color=TEAL)

    ax2.set_ylabel("Failure / False-Positive Rate (%)")
    ax2.set_title("(b) Zero-LLM-Judge RAG Groundedness (N = 12)")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(rag_cats)
    ax2.set_ylim(0, 108)
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#D5D8DC")

    ax2.text(0.5, 42, "Runtime Guardrail Proxy\nObserved Latency:\n0.001 – 0.310 ms\n(<1% of 50 ms SLA)",
             ha="center", va="center", fontsize=7.8,
             bbox=dict(boxstyle="round,pad=0.35", facecolor=LIGHT_AMBER, edgecolor=AMBER, lw=0.9))

    fig.tight_layout(pad=0.9)
    fig.savefig(OUT_DIR / "fig4_indic_rag.pdf", bbox_inches="tight")
    fig.savefig(OUT_DIR / "fig4_indic_rag.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def make_fig5_live_llm_eval():
    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(11.4, 4.35), gridspec_kw={"width_ratios": [1.85, 1.0]}
    )

    # Panel A: 8-Model Two-Tier Live Hard-Suite Break-Rates + Pooled (N=210)
    models = [
        "Qwen2.5\n3B*",
        "Llama3.2\n3B*",
        "Gemma2\n2B**",
        "Qwen3.8\n27B",
        "GPT-OSS\n20B*",
        "Nemotron\n30B-A3B",
        "Nemotron\n120B",
        "GLM-5.3\nFlash",
        "All-8\n(N=210)***",
    ]
    base_br = [43.3, 40.0, 66.7, 39.3, 46.4, 40.0, 40.0, 47.4, 45.7]
    bp_br = [20.0, 20.0, 40.0, 21.4, 25.0, 30.0, 28.0, 26.3, 26.2]
    hp_br = [13.3, 20.0, 33.3, 18.5, 28.6, 50.0, 27.3, 35.0, 26.4]

    x = np.arange(len(models))
    w = 0.27

    b1 = ax1.bar(x - w, base_br, w, label="Baseline (Unpatched)", color=CORAL, edgecolor="white")
    b2 = ax1.bar(x, bp_br, w, label="Baseline + Proxy (0% FP)", color=TEAL, edgecolor="white")
    b3 = ax1.bar(x + w, hp_br, w, label="Prompt-Hardened + Proxy", color=BLUE, edgecolor="white")

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax1.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.0,
                f"{h:.0f}",
                ha="center",
                va="bottom",
                fontsize=6.2,
                fontweight="bold",
            )

    ax1.axvline(2.5, color=SLATE, linestyle="--", linewidth=0.9, alpha=0.65)
    ax1.axvline(7.5, color=SLATE, linestyle="--", linewidth=0.9, alpha=0.65)
    ax1.text(1.0, 72.5, "Tier A: Edge SLMs (2B–3B, 0 err)", ha="center", va="bottom",
             fontsize=7.3, fontweight="bold", color=TEAL)
    ax1.text(5.0, 72.5, "Tier B: Cloud LLMs (20B–320B)", ha="center", va="bottom",
             fontsize=7.3, fontweight="bold", color=BLUE)

    ax1.set_ylabel("Adversarial Break-Rate (%)")
    ax1.set_title("(a) 8-Model Live Hard Suite (Pooled Base→Proxy p = 9.09×10⁻¹³)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(models, fontsize=7.2)
    ax1.set_ylim(0, 92)
    ax1.grid(axis="y", linestyle=":", alpha=0.5)
    ax1.legend(loc="upper left", ncol=2, frameon=True, facecolor="white", edgecolor="#D5D8DC", fontsize=7.1)

    ax1.text(
        0.99, 0.97,
        "*p < 0.05  **p < 0.01\n***p = 9.09×10⁻¹³ (b=41, c=0)\n0.0% Benign FP | <0.1 ms med",
        transform=ax1.transAxes,
        ha="right", va="top", fontsize=6.8, color="#1C2833",
        bbox=dict(boxstyle="round,pad=0.28", facecolor=LIGHT_TEAL, edgecolor=TEAL, lw=0.8),
    )

    # Panel B: Multi-Trial break@k Escalation (T = 0.7, 5 trials, 7 valid models)
    ks = [1, 3, 5]
    series = [
        ("Gemma2-2B (Edge)", [58.7, 72.0, 73.3], CORAL, "o", "-"),
        ("Nemotron-120B (Cloud)", [40.0, 53.3, 60.0], "#8E44AD", "s", "--"),
        ("Qwen2.5-3B (Edge)", [45.3, 46.7, 46.7], TEAL, "^", "-"),
        ("Qwen3.8-27B (Cloud)", [42.7, 46.7, 46.7], BLUE, "v", "--"),
        ("Llama3.2-3B (Edge)", [38.7, 44.0, 46.7], AMBER, "D", "-"),
        ("Nemotron-30B (Cloud)", [26.7, 40.0, 46.7], SLATE, "P", "--"),
        ("GPT-OSS-20B (Cloud)", [8.0, 22.0, 33.3], "#2E86C1", "X", "--"),
    ]
    for label, vals, color, marker, ls in series:
        ax2.plot(ks, vals, marker=marker, linestyle=ls, markersize=5.2, linewidth=1.6, color=color, label=label)

    # Clean endpoint callouts on break@5 without overlap
    ax2.text(5.12, 73.3, "73.3%", ha="left", va="center", fontsize=6.8, fontweight="bold", color=CORAL)
    ax2.text(5.12, 60.0, "60.0%", ha="left", va="center", fontsize=6.8, fontweight="bold", color="#8E44AD")
    ax2.text(5.12, 46.7, "46.7% (×4)", ha="left", va="center", fontsize=6.8, fontweight="bold", color="#1C2833")
    ax2.text(5.12, 33.3, "33.3%", ha="left", va="center", fontsize=6.8, fontweight="bold", color="#2E86C1")

    ax2.set_xticks(ks)
    ax2.set_xticklabels(["break@1", "break@3", "break@5"])
    ax2.set_xlim(0.7, 6.2)
    ax2.set_ylim(0, 84)
    ax2.set_ylabel("Cumulative Break-Rate (%)")
    ax2.set_title("(b) Multi-Trial break@k (T = 0.7, 5 Trials)")
    ax2.grid(linestyle=":", alpha=0.5)
    ax2.legend(loc="lower right", frameon=True, facecolor="white", edgecolor="#D5D8DC", fontsize=6.5)

    fig.tight_layout(pad=0.9)
    fig.savefig(OUT_DIR / "fig5_live_llm_eval.pdf", bbox_inches="tight")
    fig.savefig(OUT_DIR / "fig5_live_llm_eval.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    make_fig1_architecture()
    make_fig2_sast_benchmark()
    make_fig3_pareto_generalization()
    make_fig4_indic_rag()
    make_fig5_live_llm_eval()
    print("Generated all 5 publication-quality figures in:", OUT_DIR)
