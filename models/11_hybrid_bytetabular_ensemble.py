import threading
import time
from pathlib import Path

try:
    import winsound
except ImportError:
    winsound = None

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from lightgbm import LGBMClassifier
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import RobustScaler
from torch.utils.data import DataLoader, TensorDataset
from xgboost import XGBClassifier

SEED = 42
MAX_BYTES = 32768
PAD_IDX = 256
torch.manual_seed(SEED)
np.random.seed(SEED)
torch.set_num_threads(8)


class HeartbeatMonitor:
    """Prints live status every 30 seconds with forced stdout flush."""

    def __init__(self, interval: float = 30.0):
        self.interval = interval
        self.stage = "Initializing"
        self.detail = "Starting pipeline"
        self._stop = threading.Event()
        self._t0 = time.perf_counter()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()

    def update(self, stage: str, detail: str = ""):
        self.stage = stage
        self.detail = detail

    def _run(self):
        while not self._stop.wait(self.interval):
            elapsed = time.perf_counter() - self._t0
            mins, secs = divmod(int(elapsed), 60)
            msg = f"[Heartbeat {mins:02d}m {secs:02d}s] Alive | Stage: {self.stage}"
            if self.detail:
                msg += f" -> {self.detail}"
            print(msg, flush=True)

    def stop(self):
        self._stop.set()


class ByteLevelMalConv(nn.Module):
    def __init__(self, embed_dim: int = 8, channels: int = 64, kernel_size: int = 256, stride: int = 128):
        super().__init__()
        self.embed = nn.Embedding(257, embed_dim, padding_idx=PAD_IDX)
        self.conv_feat = nn.Conv1d(embed_dim, channels, kernel_size=kernel_size, stride=stride)
        self.conv_gate = nn.Conv1d(embed_dim, channels, kernel_size=kernel_size, stride=stride)
        self.bn = nn.BatchNorm1d(channels)
        self.head = nn.Sequential(nn.Dropout(0.25), nn.Linear(channels, 48), nn.SiLU(), nn.Linear(48, 1))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        emb = self.embed(x).transpose(1, 2)
        gated = self.conv_feat(emb) * torch.sigmoid(self.conv_gate(emb))
        return self.head(torch.amax(self.bn(gated), dim=-1)).squeeze(-1)


class TabularResNet(nn.Module):
    def __init__(self, in_dim: int):
        super().__init__()
        self.in_proj = nn.Sequential(nn.Linear(in_dim, 128), nn.BatchNorm1d(128), nn.SiLU(), nn.Dropout(0.25))
        self.block = nn.Sequential(
            nn.Linear(128, 128), nn.BatchNorm1d(128), nn.SiLU(), nn.Dropout(0.25),
            nn.Linear(128, 128), nn.BatchNorm1d(128),
        )
        self.head = nn.Sequential(nn.SiLU(), nn.Linear(128, 32), nn.SiLU(), nn.Linear(32, 1))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.in_proj(x)
        return self.head(h + self.block(h)).squeeze(-1)


def read_byte_window(path: Path) -> np.ndarray:
    arr = np.full(MAX_BYTES, PAD_IDX, dtype=np.uint16)
    raw = np.frombuffer(path.read_bytes()[:MAX_BYTES], dtype=np.uint8)
    arr[: len(raw)] = raw
    return arr


def heuristic_signal(df: pd.DataFrame) -> np.ndarray:
    s = np.zeros(len(df), dtype=float)
    s += np.where(df["wx_section_count"] > 0, 0.35, 0.0)
    s += np.where(df["max_section_entropy"] >= 7.2, 0.30, 0.0)
    s += np.where((df["total_imports"] <= 5) & (df["max_section_entropy"] >= 6.8), 0.25, 0.0)
    return np.clip(s, 0.0, 1.0)


def fit_cnn(X_b, y_t, pos_w, epochs=5, monitor: HeartbeatMonitor = None, prefix: str = ""):
    net = ByteLevelMalConv()
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([pos_w]))
    opt = torch.optim.AdamW(net.parameters(), lr=2e-3, weight_decay=1e-4)
    loader = DataLoader(TensorDataset(torch.from_numpy(X_b), torch.from_numpy(y_t).float()), batch_size=64, shuffle=True)
    net.train()
    for ep in range(1, epochs + 1):
        if monitor:
            monitor.update(prefix, f"Byte1DCNN Epoch {ep}/{epochs}")
        for bx, by in loader:
            opt.zero_grad()
            loss_fn(net(bx.long()), by).backward()
            opt.step()
    return net


@torch.no_grad()
def pred_cnn(net, X_b):
    net.eval()
    loader = DataLoader(TensorDataset(torch.from_numpy(X_b)), batch_size=128, shuffle=False)
    return np.concatenate([torch.sigmoid(net(bx.long())).numpy() for (bx,) in loader])


def fit_mlp(X_s, y_t, pos_w, epochs=22, monitor: HeartbeatMonitor = None, prefix: str = ""):
    net = TabularResNet(X_s.shape[1])
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([pos_w]))
    opt = torch.optim.AdamW(net.parameters(), lr=1e-3, weight_decay=1e-4)
    loader = DataLoader(TensorDataset(torch.tensor(X_s, dtype=torch.float32), torch.tensor(y_t, dtype=torch.float32)), batch_size=64, shuffle=True)
    net.train()
    for ep in range(1, epochs + 1):
        if monitor:
            monitor.update(prefix, f"TabularResNet Epoch {ep}/{epochs}")
        for bx, by in loader:
            opt.zero_grad()
            loss_fn(net(bx), by).backward()
            opt.step()
    return net


@torch.no_grad()
def pred_mlp(net, X_s):
    net.eval()
    return torch.sigmoid(net(torch.tensor(X_s, dtype=torch.float32))).numpy()


def main():
    monitor = HeartbeatMonitor(interval=30.0)
    monitor.start()

    try:
        root = Path(".") if Path("dataset_v2.csv").exists() else Path("..")
        monitor.update("1/4 Loading Data", "Reading dataset_v2.csv & 32 KB byte windows")
        print("[*] Starting Multi-Modal Byte + Tabular Fusion (30s heartbeat active)...", flush=True)

        df = pd.read_csv(root / "dataset_v2.csv")
        feature_cols = [c for c in df.columns if c not in {"filename", "sha256", "label"}]

        valid_rows, byte_list = [], []
        for idx, row in df.iterrows():
            fpath = root / "data" / ("malicious" if int(row["label"]) == 1 else "benign") / str(row["filename"])
            if fpath.exists():
                valid_rows.append(idx)
                byte_list.append(read_byte_window(fpath))

        df = df.loc[valid_rows].reset_index(drop=True)
        X_tab = df[feature_cols].fillna(0)
        X_byt = np.stack(byte_list)
        y = df["label"].astype(int).values
        print(f"[+] Loaded {len(y)} aligned binaries ({X_tab.shape[1]} tabular + {MAX_BYTES} byte features)", flush=True)

        idx_all = np.arange(len(y))
        tr_idx, te_idx = train_test_split(idx_all, test_size=0.20, stratify=y, random_state=SEED)

        X_tr_df, X_te_df = X_tab.iloc[tr_idx], X_tab.iloc[te_idx]
        X_tr_np, X_te_np = X_tr_df.values, X_te_df.values
        X_tr_b, X_te_b = X_byt[tr_idx], X_byt[te_idx]
        y_tr, y_te = y[tr_idx], y[te_idx]
        scale_pos = (y_tr == 0).sum() / max((y_tr == 1).sum(), 1)

        def make_trees():
            return {
                "et": ExtraTreesClassifier(n_estimators=250, max_depth=18, class_weight="balanced", random_state=SEED, n_jobs=-1),
                "xgb": XGBClassifier(n_estimators=250, max_depth=6, learning_rate=0.06, subsample=0.85, colsample_bytree=0.85, scale_pos_weight=scale_pos, eval_metric="logloss", random_state=SEED, n_jobs=-1),
                "lgbm": LGBMClassifier(n_estimators=250, num_leaves=31, learning_rate=0.06, class_weight="balanced", random_state=SEED, verbose=-1, n_jobs=-1),
                "hgb": HistGradientBoostingClassifier(max_iter=250, max_depth=8, learning_rate=0.06, class_weight="balanced", random_state=SEED),
            }

        skf = StratifiedKFold(n_splits=3, shuffle=True, random_state=SEED)
        oof = np.zeros((len(y_tr), 6))

        for fold, (f_tr, f_va) in enumerate(skf.split(X_tr_np, y_tr), 1):
            f_t0 = time.perf_counter()
            stage_name = f"2/4 OOF Stacking (Fold {fold}/3)"
            trees = make_trees()
            for i, k in enumerate(["et", "xgb", "lgbm", "hgb"]):
                monitor.update(stage_name, f"Fitting {k.upper()}")
                trees[k].fit(X_tr_np[f_tr], y_tr[f_tr])
                oof[f_va, i] = trees[k].predict_proba(X_tr_np[f_va])[:, 1]

            sc = RobustScaler()
            mlp_f = fit_mlp(np.clip(sc.fit_transform(X_tr_np[f_tr]), -10, 10), y_tr[f_tr], scale_pos, monitor=monitor, prefix=stage_name)
            oof[f_va, 4] = pred_mlp(mlp_f, np.clip(sc.transform(X_tr_np[f_va]), -10, 10))

            cnn_f = fit_cnn(X_tr_b[f_tr], y_tr[f_tr], scale_pos, epochs=5, monitor=monitor, prefix=stage_name)
            oof[f_va, 5] = pred_cnn(cnn_f, X_tr_b[f_va])
            print(f"[✓] OOF Fold {fold}/3 complete in {time.perf_counter() - f_t0:.1f}s", flush=True)

        monitor.update("3/4 Full Multi-Modal Fit", "Training L2 Logistic Meta-Learner")
        meta_X_tr = np.hstack([oof, heuristic_signal(X_tr_df).reshape(-1, 1)])
        meta_clf = LogisticRegression(C=0.8, class_weight="balanced", random_state=SEED)
        meta_clf.fit(meta_X_tr, y_tr)

        full_trees = make_trees()
        for k in full_trees:
            monitor.update("3/4 Full Multi-Modal Fit", f"Fitting Full {k.upper()}")
            full_trees[k].fit(X_tr_np, y_tr)

        scaler_full = RobustScaler()
        mlp_full = fit_mlp(np.clip(scaler_full.fit_transform(X_tr_np), -10, 10), y_tr, scale_pos, epochs=25, monitor=monitor, prefix="3/4 Full Multi-Modal Fit")
        cnn_full = fit_cnn(X_tr_b, y_tr, scale_pos, epochs=8, monitor=monitor, prefix="3/4 Full Multi-Modal Fit")

        monitor.update("4/4 Holdout Evaluation", "Scoring 986 test binaries & saving artifact")
        t0 = time.perf_counter()
        te_preds = [full_trees[k].predict_proba(X_te_np)[:, 1] for k in ["et", "xgb", "lgbm", "hgb"]]
        te_preds.append(pred_mlp(mlp_full, np.clip(scaler_full.transform(X_te_np), -10, 10)))
        te_preds.append(pred_cnn(cnn_full, X_te_b))
        meta_X_te = np.hstack([np.column_stack(te_preds), heuristic_signal(X_te_df).reshape(-1, 1)])
        probs = meta_clf.predict_proba(meta_X_te)[:, 1]
        latency_ms = ((time.perf_counter() - t0) / len(y_te)) * 1000

        preds = (probs >= 0.50).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_te, preds).ravel()

        metrics = {
            "Method": "11_Hybrid_ByteTabular",
            "Accuracy (%)": round(accuracy_score(y_te, preds) * 100, 2),
            "Precision": round(precision_score(y_te, preds, zero_division=0), 4),
            "Recall": round(recall_score(y_te, preds, zero_division=0), 4),
            "F1-Score": round(f1_score(y_te, preds, zero_division=0), 4),
            "ROC-AUC": round(roc_auc_score(y_te, probs), 4),
            "FPR (%)": round((fp / max(tn + fp, 1)) * 100, 2),
            "Latency (ms)": round(latency_ms, 3),
        }

        weights = dict(zip(["ET", "XGB", "LGBM", "HGB", "ResNetMLP", "Byte1DCNN", "Heuristic"], np.round(meta_clf.coef_[0], 3)))
        print(f"\n[*] Learned Multi-Modal Fusion Weights: {weights}", flush=True)
        print(f"[+] Holdout Benchmark: {metrics}", flush=True)

        art_dir = root / "models" / "artifacts"
        art_dir.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "trees": full_trees,
                "scaler": scaler_full,
                "mlp_state": mlp_full.state_dict(),
                "cnn_state": cnn_full.state_dict(),
                "meta_clf": meta_clf,
                "features": feature_cols,
                "max_bytes": MAX_BYTES,
                "pad_idx": PAD_IDX,
            },
            art_dir / "hybrid_bytetabular.pkl",
        )
        print(f"[+] Saved artifact -> {art_dir / 'hybrid_bytetabular.pkl'}", flush=True)

        bench_path = root / "models" / "benchmarks_master.csv"
        if bench_path.exists():
            bdf = pd.read_csv(bench_path)
            bdf = bdf[bdf["Method"] != "11_Hybrid_ByteTabular"]
            bdf = pd.concat([bdf, pd.DataFrame([metrics])], ignore_index=True)
            bdf.to_csv(bench_path, index=False)
            print(f"[+] Updated benchmarks -> {bench_path}", flush=True)

        if winsound:
            winsound.MessageBeep(winsound.MB_ICONASTERISK)
    finally:
        monitor.stop()


if __name__ == "__main__":
    main()