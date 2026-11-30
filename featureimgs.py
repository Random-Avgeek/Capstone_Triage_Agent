import joblib, pandas as pd, numpy as np, matplotlib.pyplot as plt, seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.metrics import confusion_matrix

df = pd.read_csv("dataset.csv").fillna(0)
artifact = joblib.load("triage_model.pkl")
rf_clf, feature_names = artifact["model"], artifact["features"]
X, y = df[feature_names], df["label"]
_, X_test, _, y_test = train_test_split(X, y, test_size=0.20, random_state=42, stratify=y)
y_pred = rf_clf.predict(X_test)

sns.set_theme(style="whitegrid", font="Times New Roman")

# Fig 4: Confusion Matrix
plt.figure(figsize=(5, 4))
sns.heatmap(confusion_matrix(y_test, y_pred), annot=True, fmt="d", cmap="Blues", cbar=False,
            xticklabels=["Benign", "Malicious"], yticklabels=["Benign", "Malicious"])
plt.title("Fig. 4: Confusion Matrix (Holdout Test Set)", weight="bold")
plt.xlabel("Predicted Label"); plt.ylabel("True Label")
plt.tight_layout(); plt.savefig("Fig4_Confusion_Matrix.png", dpi=300); plt.close()

# Fig 3: Feature Importances
plt.figure(figsize=(7, 4.5))
imp = rf_clf.feature_importances_
top_idx = np.argsort(imp)[::-1][:10]
sns.barplot(x=imp[top_idx], y=[feature_names[i] for i in top_idx], palette="viridis")
plt.title("Fig. 3: Top 10 Decision Drivers (Gini Importance)", weight="bold")
plt.xlabel("Relative Importance Score"); plt.tight_layout()
plt.savefig("Fig3_Feature_Importances.png", dpi=300); plt.close()

# Fig 2: Entropy Anomaly Scatter
plt.figure(figsize=(6, 4.5))
sns.scatterplot(data=df, x="total_imports", y="max_section_entropy", hue="label",
                palette={0: "#2b5c8f", 1: "#d95f02"}, alpha=0.85, s=60)
plt.axhline(y=7.0, color="red", linestyle="--", label="Packing Threshold (7.0)")
plt.title("Fig. 2: Imports vs. Max Section Entropy", weight="bold")
plt.xlabel("Total Imported API Functions"); plt.ylabel("Max Section Entropy (0 - 8.0)")
plt.legend(labels=["Benign (0)", "Malicious (1)", "Packing Threshold"], loc="lower right")
plt.tight_layout(); plt.savefig("Fig2_Entropy_Anomaly.png", dpi=300); plt.close()

print("[+] All 3 individual figures extracted and saved at 300 DPI!")