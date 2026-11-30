import time
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, confusion_matrix
)

SEED = 42
ARTIFACT_DIR = Path("artifacts")
ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
BENCHMARK_CSV = Path("benchmarks_master.csv")

def load_split_data(csv_path: str = "..\dataset_v2.csv"):
    df = pd.read_csv(csv_path).fillna(0)
    feature_cols = [c for c in df.columns if c not in ("filename", "label")]
    X = df[feature_cols]
    y = df["label"].values
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=SEED, stratify=y
    )
    return X_train, X_test, y_train, y_test, feature_cols

def log_and_save(model_name: str, y_test: np.ndarray, y_prob: np.ndarray, latency_ms: float, artifact_obj, artifact_filename: str):
    y_pred = (y_prob >= 0.50).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = (fp / (fp + tn)) * 100 if (fp + tn) > 0 else 0.0

    metrics = {
        "Method": model_name,
        "Accuracy (%)": round(accuracy_score(y_test, y_pred) * 100, 2),
        "Precision": round(precision_score(y_test, y_pred, zero_division=0), 4),
        "Recall": round(recall_score(y_test, y_pred, zero_division=0), 4),
        "F1-Score": round(f1_score(y_test, y_pred, zero_division=0), 4),
        "ROC-AUC": round(roc_auc_score(y_test, y_prob), 4),
        "FPR (%)": round(fpr, 2),
        "Latency (ms)": round(latency_ms, 3),
    }

    joblib.dump(artifact_obj, ARTIFACT_DIR / artifact_filename)

    if BENCHMARK_CSV.exists():
        bench = pd.read_csv(BENCHMARK_CSV)
        bench = bench[bench["Method"] != model_name]
        bench = pd.concat([bench, pd.DataFrame([metrics])], ignore_index=True)
    else:
        bench = pd.DataFrame([metrics])
    bench.to_csv(BENCHMARK_CSV, index=False)

    print(f"\n[+] {model_name} Evaluated & Saved -> artifacts/{artifact_filename}")
    for k, v in metrics.items():
        if k != "Method":
            print(f"    - {k:<14}: {v}")