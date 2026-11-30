import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import mutual_info_classif
from sklearn.inspection import permutation_importance

OUT_DIR = Path("visuals_v2")
OUT_DIR.mkdir(parents=True, exist_ok=True)

def run_feature_analysis():
    df = pd.read_csv("dataset_v2.csv").fillna(0)
    print(f"[*] Loaded dataset_v2.csv: {df.shape[0]} samples | {df.shape[1] - 2} features")
    print(f"    - Benign (0): {(df['label'] == 0).sum()} | Malicious (1): {(df['label'] == 1).sum()}")

    X = df.drop(columns=["filename", "label"])
    y = df["label"]
    feature_names = list(X.columns)

    # Identify discrete binary flags vs continuous features for accurate Mutual Information
    discrete_mask = [col.startswith("imports_") for col in feature_names]

    print("[*] Computing Mutual Information scores...")
    mi_scores = mutual_info_classif(
        X, y, discrete_features=discrete_mask, random_state=42, n_jobs=-1
    )

    # Stratified split for unbiased Permutation Importance
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    print("[*] Training reference Random Forest for Permutation & Gini Importance...")
    rf = RandomForestClassifier(
        n_estimators=200, max_depth=14, class_weight="balanced", random_state=42, n_jobs=-1
    )
    rf.fit(X_train, y_train)

    perm = permutation_importance(
        rf, X_test, y_test, scoring="roc_auc", n_repeats=15, random_state=42, n_jobs=-1
    )

    ranking_df = pd.DataFrame({
        "feature": feature_names,
        "mutual_info": mi_scores,
        "perm_importance_auc": perm.importances_mean,
        "perm_std": perm.importances_std,
        "rf_gini_importance": rf.feature_importances_,
    }).sort_values(by="mutual_info", ascending=False)

    ranking_df.to_csv(OUT_DIR / "feature_rankings_v2.csv", index=False)
    print("\n=== TOP 15 FEATURES BY MUTUAL INFORMATION ===")
    print(ranking_df.head(15).to_string(index=False))

    sns.set_theme(style="whitegrid", font="Times New Roman")
    palette = {0: "#1d4ed8", 1: "#dc2626"}

    # ---------------------------------------------------------
    # CHART 1: Mutual Information vs. Permutation Importance
    # ---------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(16, 6.5))

    top_mi = ranking_df.sort_values("mutual_info", ascending=False).head(15)
    sns.barplot(data=top_mi, x="mutual_info", y="feature", palette="viridis", ax=axes[0])
    axes[0].set_title("Top 15 Features by Mutual Information (Model-Agnostic)", fontsize=12, weight="bold")
    axes[0].set_xlabel("Mutual Information (Nats)")
    axes[0].set_ylabel("")

    top_perm = ranking_df.sort_values("perm_importance_auc", ascending=False).head(15)
    sns.barplot(data=top_perm, x="perm_importance_auc", y="feature", palette="magma", ax=axes[1])
    axes[1].set_title("Top 15 Features by Permutation Importance (ROC-AUC Drop)", fontsize=12, weight="bold")
    axes[1].set_xlabel("Mean ROC-AUC Drop When Shuffled")
    axes[1].set_ylabel("")

    plt.tight_layout()
    plt.savefig(OUT_DIR / "01_top_features_comparison.png", dpi=300)
    plt.close()

    # ---------------------------------------------------------
    # CHART 2: Entropy Distributions & W+X Section Anomalies
    # ---------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(15, 5.5))

    ent_melted = df.melt(
        id_vars=["label"],
        value_vars=["file_entropy", "max_section_entropy", "mean_section_entropy", "rsrc_entropy"],
        var_name="Entropy Metric",
        value_name="Shannon Entropy (0 - 8.0)"
    )
    ent_melted["Class"] = ent_melted["label"].map({0: "Benign", 1: "Malicious"})

    sns.boxplot(
        data=ent_melted, x="Entropy Metric", y="Shannon Entropy (0 - 8.0)",
        hue="Class", palette={"Benign": "#1d4ed8", "Malicious": "#dc2626"}, ax=axes[0]
    )
    axes[0].axhline(7.0, color="black", linestyle="--", alpha=0.7, label="Packing Threshold (7.0)")
    axes[0].set_title("Shannon Entropy Profiles Across PE Regions", fontsize=12, weight="bold")
    axes[0].tick_params(axis="x", rotation=15)

    # W+X (Writable + Executable) Section Prevalence
    df["has_wx"] = (df["wx_section_count"] > 0).astype(int)
    wx_summary = df.groupby("label")["has_wx"].mean().reset_index()
    wx_summary["Class"] = wx_summary["label"].map({0: "Benign", 1: "Malicious"})
    wx_summary["Percentage"] = wx_summary["has_wx"] * 100

    sns.barplot(
        data=wx_summary, x="Class", y="Percentage",
        palette={"Benign": "#1d4ed8", "Malicious": "#dc2626"}, ax=axes[1]
    )
    for idx, row in wx_summary.iterrows():
        axes[1].text(idx, row["Percentage"] + 1.5, f"{row['Percentage']:.1f}%", ha="center", weight="bold")
    axes[1].set_ylim(0, max(wx_summary["Percentage"].max() + 12, 20))
    axes[1].set_title("Binaries with Writable + Executable (W+X) Sections", fontsize=12, weight="bold")
    axes[1].set_ylabel("Prevalence in Corpus (%)")
    axes[1].set_xlabel("")

    plt.tight_layout()
    plt.savefig(OUT_DIR / "02_entropy_and_wx_distributions.png", dpi=300)
    plt.close()

    # ---------------------------------------------------------
    # CHART 3: Capstone x86/x64 Opcode Signature Comparison
    # ---------------------------------------------------------
    key_ops = ["op_mov", "op_push", "op_call", "op_jmp", "op_xor", "op_cmp", "op_test", "op_lea", "op_nop", "op_int"]
    avail_ops = [c for c in key_ops if c in df.columns]

    op_melted = df[df["disasm_insn_count"] > 0].melt(
        id_vars=["label"], value_vars=avail_ops, var_name="Opcode", value_name="Normalized Frequency"
    )
    op_melted["Opcode"] = op_melted["Opcode"].str.replace("op_", "", regex=False).str.upper()
    op_melted["Class"] = op_melted["label"].map({0: "Benign", 1: "Malicious"})

    plt.figure(figsize=(13, 5.5))
    sns.barplot(
        data=op_melted, x="Opcode", y="Normalized Frequency", hue="Class",
        palette={"Benign": "#1d4ed8", "Malicious": "#dc2626"}, errorbar=("ci", 95)
    )
    plt.title("Capstone Disassembly: Mean x86/x64 Instruction Distribution (First 16 KB .text)", fontsize=12, weight="bold")
    plt.ylabel("Mean Instruction Proportion")
    plt.xlabel("Assembly Mnemonic")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "03_opcode_signature_profile.png", dpi=300)
    plt.close()

    # ---------------------------------------------------------
    # CHART 4: High-Risk API Prevalence & Feature Correlation
    # ---------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(16, 6))

    api_cols = [c for c in feature_names if c.startswith("imports_")]
    api_rates = df.groupby("label")[api_cols].mean().T * 100
    api_rates["diff"] = (api_rates[1] - api_rates[0]).abs()
    top_apis = api_rates.sort_values("diff", ascending=False).head(12).drop(columns=["diff"])
    top_apis.index = top_apis.index.str.replace("imports_", "", regex=False)

    top_apis.rename(columns={0: "Benign (%)", 1: "Malicious (%)"}).plot(
        kind="barh", color=["#1d4ed8", "#dc2626"], ax=axes[0]
    )
    axes[0].invert_yaxis()
    axes[0].set_title("Top 12 Discriminating Win32 API Imports", fontsize=12, weight="bold")
    axes[0].set_xlabel("Sample Prevalence (%)")

    top_10_corr_cols = ranking_df["feature"].head(10).tolist() + ["label"]
    corr_matrix = df[top_10_corr_cols].corr()
    sns.heatmap(corr_matrix, annot=True, fmt=".2f", cmap="coolwarm", center=0, ax=axes[1], cbar=False)
    axes[1].set_title("Correlation Matrix of Top 10 Ranked Features", fontsize=12, weight="bold")

    plt.tight_layout()
    plt.savefig(OUT_DIR / "04_api_and_correlation_heatmap.png", dpi=300)
    plt.close()

    print(f"\n[+] All 4 visual charts and feature_rankings_v2.csv saved inside: {OUT_DIR.resolve()}")

if __name__ == "__main__":
    run_feature_analysis()