import time
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.svm import SVC
from sklearn.preprocessing import RobustScaler
from eval_utils import SEED, load_split_data, log_and_save

def tier1_heuristic_flags(df: pd.DataFrame) -> np.ndarray:
    score = np.zeros(len(df), dtype=float)
    score += np.where(df["wx_section_count"] > 0, 0.35, 0.0)
    score += np.where(df["max_section_entropy"] >= 7.2, 0.30, 0.0)
    score += np.where((df["total_imports"] <= 5) & (df["max_section_entropy"] >= 6.8), 0.25, 0.0)
    score += np.where(df["overlay_ratio"] > 0.50, 0.10, 0.0)
    return np.clip(score, 0.0, 1.0)

X_train, X_test, y_train, y_test, cols = load_split_data()

# Tier 2: Fast LightGBM Gate
fast_gate = LGBMClassifier(
    n_estimators=250, num_leaves=31, learning_rate=0.06,
    class_weight="balanced", random_state=SEED, verbose=-1, n_jobs=-1
)
fast_gate.fit(X_train.values, y_train)

# Tier 3: Heavy Verification Ensemble (ExtraTrees + RBF-SVM)
deep_et = ExtraTreesClassifier(n_estimators=300, max_depth=18, class_weight="balanced", random_state=SEED, n_jobs=-1)
deep_et.fit(X_train.values, y_train)

scaler = RobustScaler()
X_tr_s = np.clip(scaler.fit_transform(X_train.values), -10, 10)
deep_svm = SVC(C=2.0, kernel="rbf", probability=True, class_weight="balanced", random_state=SEED)
deep_svm.fit(X_tr_s, y_train)

# Cascaded Inference on Holdout Set
t0 = time.perf_counter()
h_scores = tier1_heuristic_flags(X_test)
gate_probs = fast_gate.predict_proba(X_test.values)[:, 1]
final_probs = gate_probs.copy()

# Escalate gray-zone or heuristic-flagged disagreements to Tier 3
uncertain_mask = ((gate_probs > 0.15) & (gate_probs < 0.85)) | ((h_scores >= 0.65) & (gate_probs < 0.50))
if uncertain_mask.any():
    X_unc = X_test.values[uncertain_mask]
    et_p = deep_et.predict_proba(X_unc)[:, 1]
    svm_p = deep_svm.predict_proba(np.clip(scaler.transform(X_unc), -10, 10))[:, 1]
    final_probs[uncertain_mask] = 0.45 * gate_probs[uncertain_mask] + 0.30 * et_p + 0.25 * svm_p

ms = ((time.perf_counter() - t0) / len(X_test)) * 1000
print(f"[*] Cascade Escalation Rate: {uncertain_mask.mean()*100:.2f}% ({uncertain_mask.sum()}/{len(X_test)} samples escalated)")

artifact = {"gate": fast_gate, "deep_et": deep_et, "deep_svm": deep_svm, "scaler": scaler, "features": cols}
log_and_save("07_MultiLayer_Cascade", y_test, final_probs, ms, artifact, "multilayer_cascade.pkl")