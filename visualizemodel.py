import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path

OUT_DIR = Path("visuals_v2/model_performances")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def generate_benchmark_charts():
    df = pd.read_csv("models/benchmarks_master.csv")
    df = df.sort_values("Method").reset_index(drop=True)

    # Tag Standalone (01-06) vs. Multi-Layer (07-09)
    df["Paradigm"] = df["Method"].apply(
        lambda m: "Multi-Layer Architecture" if "MultiLayer" in m else "Standalone Classifier"
    )
    df["Short_Name"] = df["Method"].str.replace(r"^\d+_", "", regex=True).str.replace("MultiLayer_", "ML: ", regex=False)

    sns.set_theme(style="whitegrid", font="Times New Roman")
    palette = {"Standalone Classifier": "#2563eb", "Multi-Layer Architecture": "#dc2626"}

    # =========================================================================
    # COMPOSITE 4-PANEL FIGURE (300 DPI)
    # =========================================================================
    fig, axes = plt.subplots(2, 2, figsize=(16, 11))

    # --- Panel 1: F1-Score Ranking ---
    ax1 = axes[0, 0]
    sns.barplot(
        data=df, x="F1-Score", y="Short_Name", hue="Paradigm",
        palette=palette, dodge=False, ax=ax1
    )
    min_f1 = max(0.85, df["F1-Score"].min() - 0.02)
    ax1.set_xlim(min_f1, 1.005)
    for idx, row in df.iterrows():
        ax1.text(row["F1-Score"] + 0.001, idx, f"{row['F1-Score']:.4f}", va="center", fontsize=9.5, weight="bold")
    ax1.set_title("(a) F1-Score Across All 9 Detection Methods", fontsize=12, weight="bold")
    ax1.set_xlabel("F1-Score")
    ax1.set_ylabel("")
    ax1.legend(loc="lower right", frameon=True)

    # --- Panel 2: False Positive Rate (FPR %) ---
    ax2 = axes[0, 1]
    sns.barplot(
        data=df, x="FPR (%)", y="Short_Name", hue="Paradigm",
        palette=palette, dodge=False, ax=ax2
    )
    ax2.set_xlim(0, df["FPR (%)"].max() * 1.22)
    for idx, row in df.iterrows():
        ax2.text(row["FPR (%)"] + 0.03, idx, f"{row['FPR (%)']:.2f}%", va="center", fontsize=9.5, weight="bold")
    ax2.set_title("(b) False Positive Rate (Lower is Better)", fontsize=12, weight="bold")
    ax2.set_xlabel("False Positive Rate (%)")
    ax2.set_ylabel("")
    ax2.get_legend().remove()

    # --- Panel 3: Precision vs. Recall Frontier ---
    ax3 = axes[1, 0]
    sns.scatterplot(
        data=df, x="Recall", y="Precision", hue="Paradigm", style="Paradigm",
        palette=palette, s=160, markers={"Standalone Classifier": "o", "Multi-Layer Architecture": "D"}, ax=ax3
    )
    for _, row in df.iterrows():
        ax3.annotate(
            row["Short_Name"],
            (row["Recall"], row["Precision"]),
            textcoords="offset points", xytext=(6, 4), fontsize=8.5
        )
    ax3.set_xlim(df["Recall"].min() - 0.015, 1.005)
    ax3.set_ylim(df["Precision"].min() - 0.015, 1.005)
    ax3.set_title("(c) Precision vs. Recall Tradeoff Frontier", fontsize=12, weight="bold")
    ax3.set_xlabel("Malicious Recall (True Positive Rate)")
    ax3.set_ylabel("Precision")
    ax3.legend(loc="lower left", frameon=True)

    # --- Panel 4: Accuracy (%) vs. Inference Latency (ms) ---
    ax4 = axes[1, 1]
    sns.scatterplot(
        data=df, x="Latency (ms)", y="Accuracy (%)", hue="Paradigm", style="Paradigm",
        palette=palette, s=160, markers={"Standalone Classifier": "o", "Multi-Layer Architecture": "D"}, ax=ax4
    )
    ax4.set_xscale("log")
    for _, row in df.iterrows():
        ax4.annotate(
            row["Short_Name"],
            (row["Latency (ms)"], row["Accuracy (%)"]),
            textcoords="offset points", xytext=(6, 4), fontsize=8.5
        )
    ax4.set_ylim(df["Accuracy (%)"].min() - 0.4, 100.1)
    ax4.set_title("(d) Accuracy vs. Per-Binary Latency (Log Scale)", fontsize=12, weight="bold")
    ax4.set_xlabel("Inference Latency per Binary (ms, log scale)")
    ax4.set_ylabel("Holdout Accuracy (%)")
    ax4.get_legend().remove()

    plt.suptitle("Static PE Malware Detection: 9-Model Standalone vs. Multi-Layer Benchmark", fontsize=14, weight="bold", y=0.995)
    plt.tight_layout()
    composite_path = OUT_DIR / "05_all_9_models_benchmark.png"
    plt.savefig(composite_path, dpi=300)
    plt.close()

    # =========================================================================
    # STANDALONE HIGH-RES BAR CHART (F1-SCORE & ACCURACY) FOR REPORT INSERTION
    # =========================================================================
    plt.figure(figsize=(11, 5.5))
    melted = df.melt(id_vars=["Short_Name"], value_vars=["Accuracy (%)", "FPR (%)"], var_name="Metric", value_name="Value")
    sns.barplot(data=df, x="Accuracy (%)", y="Short_Name", hue="Paradigm", palette=palette, dodge=False)
    plt.xlim(max(95.0, df["Accuracy (%)"].min() - 0.5), 100.2)
    for idx, row in df.iterrows():
        plt.text(row["Accuracy (%)"] + 0.04, idx, f"{row['Accuracy (%)']:.2f}% (AUC: {row['ROC-AUC']:.4f})", va="center", fontsize=9.5, weight="bold")
    plt.title("Holdout Accuracy & ROC-AUC Comparison (All 9 Detection Architectures)", fontsize=12, weight="bold")
    plt.xlabel("Accuracy (%)")
    plt.ylabel("")
    plt.legend(loc="lower right", frameon=True)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "06_accuracy_auc_9_models.png", dpi=300)
    plt.close()

    print(f"[+] Saved 4-panel benchmark chart -> {composite_path.resolve()}")
    print(f"[+] Saved standalone accuracy chart -> {(OUT_DIR / '06_accuracy_auc_9_models.png').resolve()}")


if __name__ == "__main__":
    generate_benchmark_charts()