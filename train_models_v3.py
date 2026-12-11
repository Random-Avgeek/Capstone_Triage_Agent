import shutil
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier

from triage_and_remediate_v3 import (
    CASCADE_ARTIFACT_PATH,
    HYBRID_ARTIFACT_PATH,
    STACKED_ARTIFACT_PATH,
    ByteLevelMalConv,
    TabularResNet,
    heuristic_signal,
)

MAX_BYTES = 32768
PAD_IDX = 256
RANDOM_STATE = 42


# =============================================================================
# 1. Raw Byte Matrix Loader (for ByteLevelMalConv)
# =============================================================================

def load_raw_byte_matrix(df: pd.DataFrame) -> np.ndarray:
    """Load the first 32,768 bytes of every binary into a compact uint16 matrix."""
    benign_map = {f.name: f for f in Path("data/benign").glob("*") if f.is_file()}
    malicious_map = {f.name: f for f in Path("data/malicious").glob("*.bin") if f.is_file()}

    n_samples = len(df)
    byte_matrix = np.full((n_samples, MAX_BYTES), PAD_IDX, dtype=np.uint16)
    missing = 0

    for idx, (fname, label) in enumerate(zip(df["filename"], df["label"])):
        fpath = malicious_map.get(fname) if int(label) == 1 else benign_map.get(fname)
        if fpath is None:
            fpath = benign_map.get(fname) or malicious_map.get(fname)
        if fpath is not None and fpath.exists():
            try:
                with open(fpath, "rb") as f:
                    raw = f.read(MAX_BYTES)
                arr = np.frombuffer(raw, dtype=np.uint8)
                byte_matrix[idx, : len(arr)] = arr
            except OSError:
                missing += 1
        else:
            missing += 1

    if missing > 0:
        print(f"[!] Warning: {missing} binaries were not found on disk (padded for 1D-CNN).")
    return byte_matrix


# =============================================================================
# 2. PyTorch Training Helpers (TabularResNet & ByteLevelMalConv)
# =============================================================================

def train_tabular_resnet(
    X_train_s: np.ndarray,
    y_train: np.ndarray,
    epochs: int = 18,
    batch_size: int = 128,
    lr: float = 1e-3,
) -> TabularResNet:
    torch.manual_seed(RANDOM_STATE)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = TabularResNet(X_train_s.shape[1]).to(device)

    ds = TensorDataset(
        torch.tensor(X_train_s, dtype=torch.float32),
        torch.tensor(y_train, dtype=torch.float32),
    )
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    criterion = nn.BCEWithLogitsLoss()

    model.train()
    for _ in range(epochs):
        for bx, by in loader:
            bx, by = bx.to(device), by.to(device)
            optimizer.zero_grad()
            logits = model(bx).view(-1)
            loss = criterion(logits, by)
            loss.backward()
            optimizer.step()

    model.cpu().eval()
    return model


@torch.no_grad()
def predict_tabular_resnet(model: TabularResNet, X_s: np.ndarray) -> np.ndarray:
    model.eval()
    preds = []
    for start in range(0, len(X_s), 512):
        batch = torch.tensor(X_s[start : start + 512], dtype=torch.float32)
        probs = torch.sigmoid(model(batch).view(-1)).numpy()
        preds.append(probs)
    return np.concatenate(preds)


def train_byte_malconv(
    bytes_train: np.ndarray,
    y_train: np.ndarray,
    epochs: int = 7,
    batch_size: int = 64,
    lr: float = 1e-3,
) -> ByteLevelMalConv:
    torch.manual_seed(RANDOM_STATE)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = ByteLevelMalConv(pad_idx=PAD_IDX).to(device)

    n = len(bytes_train)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    criterion = nn.BCEWithLogitsLoss()

    model.train()
    for ep in range(1, epochs + 1):
        perm = np.random.permutation(n)
        total_loss = 0.0
        steps = 0
        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            bx = torch.tensor(bytes_train[idx].astype(np.int64), dtype=torch.long, device=device)
            by = torch.tensor(y_train[idx], dtype=torch.float32, device=device)
            optimizer.zero_grad()
            logits = model(bx).view(-1)
            loss = criterion(logits, by)
            loss.backward()
            optimizer.step()
            total_loss += float(loss.item())
            steps += 1
        print(f"      [Byte-1DCNN] Epoch {ep}/{epochs} | BCE Loss: {total_loss / max(steps, 1):.4f}")

    model.cpu().eval()
    return model


@torch.no_grad()
def predict_byte_malconv(model: ByteLevelMalConv, bytes_arr: np.ndarray) -> np.ndarray:
    model.eval()
    preds = []
    for start in range(0, len(bytes_arr), 128):
        chunk = bytes_arr[start : start + 128].astype(np.int64)
        bx = torch.from_numpy(chunk)
        probs = torch.sigmoid(model(bx).view(-1)).numpy()
        preds.append(probs)
    return np.concatenate(preds)


# =============================================================================
# 3. Tree Factory & Evaluation Helper
# =============================================================================

def _make_base_trees() -> dict:
    return {
        "rf": RandomForestClassifier(
            n_estimators=300, max_features="sqrt", random_state=RANDOM_STATE, n_jobs=-1
        ),
        "et": ExtraTreesClassifier(
            n_estimators=300, max_features="sqrt", random_state=RANDOM_STATE, n_jobs=-1
        ),
        "xgb": XGBClassifier(
            n_estimators=350,
            max_depth=7,
            learning_rate=0.06,
            subsample=0.85,
            colsample_bytree=0.80,
            eval_metric="logloss",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
        "lgbm": LGBMClassifier(
            n_estimators=350,
            num_leaves=63,
            learning_rate=0.06,
            colsample_bytree=0.80,
            subsample=0.85,
            random_state=RANDOM_STATE,
            n_jobs=-1,
            verbose=-1,
        ),
        "hgb": HistGradientBoostingClassifier(
            max_iter=300, max_leaf_nodes=63, learning_rate=0.06, random_state=RANDOM_STATE
        ),
    }


def _print_eval(name: str, y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.50) -> None:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / max(tn + fp, 1)
    recall = tp / max(tp + fn, 1)
    acc = accuracy_score(y_true, y_pred)
    auc = roc_auc_score(y_true, y_prob)
    print(
        f"  {name:<20} | Acc: {acc*100:6.2f}% | AUC: {auc:.4f} | "
        f"Recall: {recall*100:6.2f}% | FPR: {fpr*100:5.2f}% | [TN:{tn} FP:{fp} FN:{fn} TP:{tp}]"
    )


def _backup_existing_artifacts() -> None:
    backup_dir = Path("models/artifacts/backup_78feat")
    for p in (CASCADE_ARTIFACT_PATH, STACKED_ARTIFACT_PATH, HYBRID_ARTIFACT_PATH):
        if p.exists():
            backup_dir.mkdir(parents=True, exist_ok=True)
            dst = backup_dir / p.name
            if not dst.exists():
                shutil.copy2(p, dst)


# =============================================================================
# 4. Main End-to-End 11-Model Training Pipeline
# =============================================================================

def main() -> None:
    csv_path = Path("dataset_v3.csv")
    df = pd.read_csv(csv_path)
    feature_cols = [c for c in df.columns if c not in ("filename", "label")]
    X_df = df[feature_cols].fillna(0)
    y = df["label"].values.astype(int)

    print(f"[*] Loaded {csv_path} -> {len(df)} samples | {len(feature_cols)} features")
    print("[*] Loading raw binary headers (first 32 KB) for Byte-1DCNN...")
    raw_bytes_all = load_raw_byte_matrix(df)

    indices = np.arange(len(df))
    train_idx, test_idx = train_test_split(
        indices, test_size=0.20, random_state=RANDOM_STATE, stratify=y
    )

    X_train_df, X_test_df = X_df.iloc[train_idx].reset_index(drop=True), X_df.iloc[test_idx].reset_index(drop=True)
    X_train, X_test = X_train_df.values, X_test_df.values
    y_train, y_test = y[train_idx], y[test_idx]
    bytes_train, bytes_test = raw_bytes_all[train_idx], raw_bytes_all[test_idx]

    print(f"[*] Stratified Split -> Train: {len(train_idx)} | Test Holdout: {len(test_idx)}")

    # -------------------------------------------------------------------------
    # Step A: 3-Fold Out-of-Fold Predictions for Leak-Free Meta-Learners
    # -------------------------------------------------------------------------
    print("\n[*] Stage 1/3: Generating 3-Fold Out-of-Fold predictions for meta-learners...")
    skf = StratifiedKFold(n_splits=3, shuffle=True, random_state=RANDOM_STATE)
    oof_preds = {k: np.zeros(len(X_train)) for k in ("rf", "et", "xgb", "lgbm", "hgb", "mlp", "cnn")}

    for fold, (tr_i, va_i) in enumerate(skf.split(X_train, y_train), start=1):
        print(f"    -> Fold {fold}/3...")
        fold_scaler = StandardScaler().fit(X_train[tr_i])
        X_tr_s = np.clip(fold_scaler.transform(X_train[tr_i]), -10, 10)
        X_va_s = np.clip(fold_scaler.transform(X_train[va_i]), -10, 10)

        fold_trees = _make_base_trees()
        for k, clf in fold_trees.items():
            clf.fit(X_train[tr_i], y_train[tr_i])
            oof_preds[k][va_i] = clf.predict_proba(X_train[va_i])[:, 1]

        fold_mlp = train_tabular_resnet(X_tr_s, y_train[tr_i], epochs=14)
        oof_preds["mlp"][va_i] = predict_tabular_resnet(fold_mlp, X_va_s)

        fold_cnn = train_byte_malconv(bytes_train[tr_i], y_train[tr_i], epochs=5)
        oof_preds["cnn"][va_i] = predict_byte_malconv(fold_cnn, bytes_train[va_i])

    h_train = np.asarray(heuristic_signal(X_train_df, include_overlay=False), dtype=np.float32)
    h_test = np.asarray(heuristic_signal(X_test_df, include_overlay=False), dtype=np.float32)

    # Fit Stacked Meta-Learner: [rf, et, xgb, lgbm, hgb, mlp, h_sig]
    Z_stacked_oof = np.column_stack([
        oof_preds["rf"], oof_preds["et"], oof_preds["xgb"],
        oof_preds["lgbm"], oof_preds["hgb"], oof_preds["mlp"], h_train,
    ])
    stacked_meta = LogisticRegression(C=1.0, random_state=RANDOM_STATE).fit(Z_stacked_oof, y_train)

    # Fit Hybrid Meta-Learner: [et, xgb, lgbm, hgb, mlp, cnn, h_sig]
    Z_hybrid_oof = np.column_stack([
        oof_preds["et"], oof_preds["xgb"], oof_preds["lgbm"],
        oof_preds["hgb"], oof_preds["mlp"], oof_preds["cnn"], h_train,
    ])
    hybrid_meta = LogisticRegression(C=1.0, random_state=RANDOM_STATE).fit(Z_hybrid_oof, y_train)

    # -------------------------------------------------------------------------
    # Step B: Fit Full Production Base Learners on 100% of Training Set
    # -------------------------------------------------------------------------
    print("\n[*] Stage 2/3: Training full production models on 278-feature corpus...")
    scaler = StandardScaler().fit(X_train)
    X_train_s = np.clip(scaler.transform(X_train), -10, 10)
    X_test_s = np.clip(scaler.transform(X_test), -10, 10)

    full_trees = _make_base_trees()
    test_probs = {}
    for k, clf in full_trees.items():
        clf.fit(X_train, y_train)
        test_probs[k] = clf.predict_proba(X_test)[:, 1]

    deep_svm = SVC(C=2.0, kernel="rbf", gamma="scale", probability=True, random_state=RANDOM_STATE)
    deep_svm.fit(X_train_s, y_train)
    test_probs["svm"] = deep_svm.predict_proba(X_test_s)[:, 1]

    full_mlp = train_tabular_resnet(X_train_s, y_train, epochs=18)
    test_probs["mlp"] = predict_tabular_resnet(full_mlp, X_test_s)

    full_cnn = train_byte_malconv(bytes_train, y_train, epochs=7)
    test_probs["cnn"] = predict_byte_malconv(full_cnn, bytes_test)

    # -------------------------------------------------------------------------
    # Step C: Holdout Evaluation Across All Individual & Ensemble Engines
    # -------------------------------------------------------------------------
    print("\n" + "=" * 92)
    print("                    278-FEATURE HOLDOUT BENCHMARK (20% TEST SET)")
    print("=" * 92)
    for label_name, key in [
        ("RandomForest", "rf"),
        ("ExtraTrees", "et"),
        ("XGBoost", "xgb"),
        ("LightGBM", "lgbm"),
        ("HistGBDT", "hgb"),
        ("SVM-RBF (Scaled)", "svm"),
        ("Tabular ResNet-MLP", "mlp"),
        ("Byte-1DCNN (32KB)", "cnn"),
    ]:
        _print_eval(label_name, y_test, test_probs[key])

    # Cascade Engine Holdout Evaluation
    h_test_ov = np.asarray(heuristic_signal(X_test_df, include_overlay=True), dtype=np.float32)
    gate_p = test_probs["lgbm"]
    escalate = ((gate_p > 0.15) & (gate_p < 0.85)) | ((h_test_ov >= 0.65) & (gate_p < 0.50))
    cascade_p = np.where(
        escalate,
        0.45 * gate_p + 0.30 * test_probs["et"] + 0.25 * test_probs["svm"],
        gate_p,
    )
    _print_eval("ENGINE: CASCADE", y_test, cascade_p, threshold=0.35)

    # Stacked Engine Holdout Evaluation
    Z_stacked_test = np.column_stack([
        test_probs["rf"], test_probs["et"], test_probs["xgb"],
        test_probs["lgbm"], test_probs["hgb"], test_probs["mlp"], h_test,
    ])
    stacked_p = stacked_meta.predict_proba(Z_stacked_test)[:, 1]
    _print_eval("ENGINE: STACKED", y_test, stacked_p, threshold=0.35)

    # Hybrid Engine Holdout Evaluation
    Z_hybrid_test = np.column_stack([
        test_probs["et"], test_probs["xgb"], test_probs["lgbm"],
        test_probs["hgb"], test_probs["mlp"], test_probs["cnn"], h_test,
    ])
    hybrid_p = hybrid_meta.predict_proba(Z_hybrid_test)[:, 1]
    _print_eval("ENGINE: HYBRID", y_test, hybrid_p, threshold=0.26)
    print("=" * 92)

    print("\n[Classification Report — HYBRID Multi-Modal Engine @ 0.26 Threshold]")
    print(classification_report(y_test, (hybrid_p >= 0.26).astype(int), target_names=["Benign", "Malicious"]))

    # -------------------------------------------------------------------------
    # Step D: Save Production Bundles (Matching MultiLayerTriageEngine)
    # -------------------------------------------------------------------------
    print("[*] Stage 3/3: Saving upgraded 278-feature model bundles...")
    _backup_existing_artifacts()
    for p in (CASCADE_ARTIFACT_PATH, STACKED_ARTIFACT_PATH, HYBRID_ARTIFACT_PATH):
        p.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        {
            "features": feature_cols,
            "scaler": scaler,
            "gate": full_trees["lgbm"],
            "deep_et": full_trees["et"],
            "deep_svm": deep_svm,
        },
        CASCADE_ARTIFACT_PATH,
    )

    joblib.dump(
        {
            "features": feature_cols,
            "scaler": scaler,
            "learners": {k: full_trees[k] for k in ("rf", "et", "xgb", "lgbm", "hgb")},
            "mlp_state": full_mlp.state_dict(),
            "meta_clf": stacked_meta,
        },
        STACKED_ARTIFACT_PATH,
    )

    joblib.dump(
        {
            "features": feature_cols,
            "scaler": scaler,
            "trees": {k: full_trees[k] for k in ("et", "xgb", "lgbm", "hgb")},
            "mlp_state": full_mlp.state_dict(),
            "cnn_state": full_cnn.state_dict(),
            "max_bytes": MAX_BYTES,
            "pad_idx": PAD_IDX,
            "meta_clf": hybrid_meta,
        },
        HYBRID_ARTIFACT_PATH,
    )

    print(f"[+] Saved Cascade bundle -> {CASCADE_ARTIFACT_PATH}")
    print(f"[+] Saved Stacked bundle -> {STACKED_ARTIFACT_PATH}")
    print(f"[+] Saved Hybrid bundle  -> {HYBRID_ARTIFACT_PATH}")


if __name__ == "__main__":
    main()