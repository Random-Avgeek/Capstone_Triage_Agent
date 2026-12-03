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
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from torch.utils.data import DataLoader, TensorDataset

SEED = 42
MAX_BYTES = 32768   # First 32 KB: captures DOS/COFF/Optional headers, IAT, and entry stub
PAD_IDX = 256
BATCH_SIZE = 64     # Larger batch improves AVX2 CPU cache utilization (62 batches/epoch)
EPOCHS = 8
LR = 2e-3

torch.manual_seed(SEED)
np.random.seed(SEED)
torch.set_num_threads(8)


class ByteLevelMalConv(nn.Module):
    def __init__(self, embed_dim: int = 8, channels: int = 64, kernel_size: int = 256, stride: int = 128):
        super().__init__()
        self.embed = nn.Embedding(257, embed_dim, padding_idx=PAD_IDX)
        self.conv_feat = nn.Conv1d(embed_dim, channels, kernel_size=kernel_size, stride=stride)
        self.conv_gate = nn.Conv1d(embed_dim, channels, kernel_size=kernel_size, stride=stride)
        self.bn = nn.BatchNorm1d(channels)
        self.head = nn.Sequential(
            nn.Dropout(0.25),
            nn.Linear(channels, 48),
            nn.SiLU(),
            nn.Linear(48, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        emb = self.embed(x).transpose(1, 2)
        gated = self.conv_feat(emb) * torch.sigmoid(self.conv_gate(emb))
        pooled = torch.amax(self.bn(gated), dim=-1)
        return self.head(pooled).squeeze(-1)


def read_byte_window(path: Path, max_len: int = MAX_BYTES) -> np.ndarray:
    arr = np.full(max_len, PAD_IDX, dtype=np.uint16)  # ~308 MB total RAM footprint
    raw = np.frombuffer(path.read_bytes()[:max_len], dtype=np.uint8)
    arr[: len(raw)] = raw
    return arr


def load_aligned_byte_corpus():
    root = Path(".") if Path("dataset_v2.csv").exists() else Path("..")
    df = pd.read_csv(root / "dataset_v2.csv")
    benign_dir = root / "data" / "benign"
    malicious_dir = root / "data" / "malicious"

    t_load = time.perf_counter()
    X_bytes, y_labels = [], []
    for _, row in df.iterrows():
        label = int(row["label"])
        fname = str(row["filename"])
        fpath = (malicious_dir / fname) if label == 1 else (benign_dir / fname)
        if fpath.exists():
            X_bytes.append(read_byte_window(fpath))
            y_labels.append(label)

    X_all = np.stack(X_bytes)
    y_all = np.array(y_labels, dtype=np.int64)
    print(f"[+] Loaded {len(y_all)} binaries (32 KB window) in {time.perf_counter() - t_load:.2f}s")
    return train_test_split(X_all, y_all, test_size=0.20, stratify=y_all, random_state=SEED)


def train_and_evaluate():
    X_train, X_test, y_train, y_test = load_aligned_byte_corpus()
    device = torch.device("cpu")

    pos_weight = torch.tensor([(y_train == 0).sum() / max((y_train == 1).sum(), 1)], device=device)
    model = ByteLevelMalConv().to(device)
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    optimizer = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=EPOCHS)

    train_loader = DataLoader(
        TensorDataset(torch.from_numpy(X_train), torch.from_numpy(y_train).float()),
        batch_size=BATCH_SIZE,
        shuffle=True,
        num_workers=0,
    )

    batches_per_epoch = len(train_loader)
    total_batches = batches_per_epoch * EPOCHS
    print(f"[*] Fast CPU Training | {batches_per_epoch} batches/epoch ({total_batches} total batches)\n")

    train_start = time.perf_counter()
    completed_batches = 0

    for epoch in range(1, EPOCHS + 1):
        model.train()
        ep_start = time.perf_counter()
        running_loss = 0.0

        for b_idx, (bx, by) in enumerate(train_loader, 1):
            bx = bx.to(device, dtype=torch.long)
            by = by.to(device)

            optimizer.zero_grad()
            loss = criterion(model(bx), by)
            loss.backward()
            optimizer.step()

            running_loss += loss.item() * len(by)
            completed_batches += 1

            if b_idx % 20 == 0 or b_idx == batches_per_epoch:
                elapsed = time.perf_counter() - train_start
                eta = (elapsed / completed_batches) * (total_batches - completed_batches)
                print(
                    f"    Epoch {epoch:02d}/{EPOCHS:02d} | Batch {b_idx:02d}/{batches_per_epoch:02d} "
                    f"| Loss: {loss.item():.4f} | Elapsed: {elapsed:5.1f}s | ETA: {eta:5.1f}s"
                )

        scheduler.step()
        print(f"[✓] Epoch {epoch:02d}/{EPOCHS:02d} DONE in {time.perf_counter() - ep_start:.1f}s | Avg Loss: {running_loss / len(y_train):.4f}\n")

    total_train_sec = time.perf_counter() - train_start
    print(f"[✓] ALL {total_batches} TRAINING BATCHES COMPLETE in {total_train_sec / 60:.2f} mins ({total_train_sec:.1f}s)!")
    if winsound:
        winsound.MessageBeep(winsound.MB_ICONASTERISK)

    model.eval()
    test_loader = DataLoader(TensorDataset(torch.from_numpy(X_test)), batch_size=128, shuffle=False, num_workers=0)
    probs_list = []
    t0 = time.perf_counter()
    with torch.no_grad():
        for (bx,) in test_loader:
            probs_list.append(torch.sigmoid(model(bx.to(device, dtype=torch.long))).cpu().numpy())
    latency_ms = ((time.perf_counter() - t0) / len(y_test)) * 1000

    probs = np.concatenate(probs_list)
    preds = (probs >= 0.50).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, preds).ravel()

    metrics = {
        "Method": "10_ByteLevel_1DCNN",
        "Accuracy (%)": round(accuracy_score(y_test, preds) * 100, 2),
        "Precision": round(precision_score(y_test, preds, zero_division=0), 4),
        "Recall": round(recall_score(y_test, preds, zero_division=0), 4),
        "F1-Score": round(f1_score(y_test, preds, zero_division=0), 4),
        "ROC-AUC": round(roc_auc_score(y_test, probs), 4),
        "FPR (%)": round((fp / max(tn + fp, 1)) * 100, 2),
        "Latency (ms)": round(latency_ms, 3),
    }

    print("\n[+] Holdout Benchmark Result:")
    for k, v in metrics.items():
        print(f"    {k:<14}: {v}")

    art_dir = Path("models/artifacts") if Path("models/artifacts").exists() else Path("artifacts")
    art_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = art_dir / "byte_level_1d_cnn.pkl"
    joblib.dump(
        {
            "state_dict": {k: v.cpu() for k, v in model.state_dict().items()},
            "max_bytes": MAX_BYTES,
            "pad_idx": PAD_IDX,
            "arch": {"embed_dim": 8, "channels": 64, "kernel_size": 256, "stride": 128},
        },
        artifact_path,
    )
    print(f"[+] Saved artifact -> {artifact_path}")

    bench_path = Path("models/benchmarks_master.csv") if Path("models/benchmarks_master.csv").exists() else Path("benchmarks_master.csv")
    if bench_path.exists():
        bdf = pd.read_csv(bench_path)
        bdf = bdf[bdf["Method"] != "10_ByteLevel_1DCNN"]
        bdf = pd.concat([bdf, pd.DataFrame([metrics])], ignore_index=True)
        bdf.to_csv(bench_path, index=False)
        print(f"[+] Appended metrics -> {bench_path}")


if __name__ == "__main__":
    train_and_evaluate()