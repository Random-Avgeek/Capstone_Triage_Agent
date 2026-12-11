import json
import os
from datetime import datetime
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn

RL_MEMORY_PATH = Path("reports/rl_memory.json")
RL_POLICY_PATH = Path("models/artifacts/rl_policy.pt")

RL_ACTIONS = [-0.35, -0.15, 0.0, 0.15, 0.35]
NEUTRAL_ACTION_IDX = 2
STATE_DIM = 18
MIN_WARMUP_SAMPLES = 3


class ContextualBanditNet(nn.Module):
    """Lightweight Q-network mapping 18-D PE/ensemble context to 5 calibration offsets."""

    def __init__(self, state_dim: int = STATE_DIM, num_actions: int = len(RL_ACTIONS)):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(state_dim, 48),
            nn.SiLU(),
            nn.Linear(48, 32),
            nn.SiLU(),
            nn.Linear(32, num_actions),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def load_rl_memory() -> dict:
    default = {"pending_contexts": {}, "replay_buffer": []}
    if RL_MEMORY_PATH.exists():
        try:
            data = json.loads(RL_MEMORY_PATH.read_text(encoding="utf-8"))
            data.setdefault("pending_contexts", {})
            data.setdefault("replay_buffer", [])
            return data
        except Exception:
            pass
    return default


def build_state_vector(
    row: dict,
    layer_probs: dict,
    raw_ml_prob: float,
    disagreement_gap: float,
    flagged_apis: list[str],
) -> list[float]:
    """Encode ensemble probabilities + PE structural context into a normalized 18-D state."""
    model_keys = [
        "ET", "XGB", "LGBM", "HGB", "RF",
        "ResNet-MLP", "Byte-1DCNN", "SVM_RBF_Deep", "Heuristic",
    ]
    probs_vec = [float(layer_probs.get(k, raw_ml_prob)) for k in model_keys]

    struct_vec = [
        float(raw_ml_prob),
        float(np.clip(disagreement_gap, 0.0, 1.0)),
        1.0 if row.get("_auth_signed") else 0.0,
        float(np.clip(row.get("max_section_entropy", 0.0) / 8.0, 0.0, 1.0)),
        float(np.clip(row.get("rsrc_entropy", 0.0) / 8.0, 0.0, 1.0)),
        float(np.clip(row.get("wx_section_count", 0) / 4.0, 0.0, 1.0)),
        float(np.clip(row.get("overlay_ratio", 0.0), 0.0, 1.0)),
        float(np.clip(row.get("total_imports", 0) / 200.0, 0.0, 1.0)),
        float(np.clip(len(flagged_apis) / 10.0, 0.0, 1.0)),
    ]
    return probs_vec + struct_vec


def _load_policy() -> ContextualBanditNet:
    model = ContextualBanditNet()
    if RL_POLICY_PATH.exists():
        try:
            state_dict = torch.load(RL_POLICY_PATH, map_location="cpu", weights_only=True)
            model.load_state_dict(state_dict)
        except Exception:
            pass
    model.eval()
    return model


def predict_rl_adjustment(state_vec: list[float]) -> tuple[float, int, str]:
    """Select a conservative probability offset from the learned RL policy."""
    mem = load_rl_memory()
    n_samples = len(mem["replay_buffer"])
    if n_samples < MIN_WARMUP_SAMPLES or not RL_POLICY_PATH.exists():
        return 0.0, NEUTRAL_ACTION_IDX, f"RL Warmup ({n_samples}/{MIN_WARMUP_SAMPLES} samples)"

    model = _load_policy()
    with torch.no_grad():
        q_vals = model(torch.tensor([state_vec], dtype=torch.float32)).squeeze(0).numpy()

    best_idx = int(np.argmax(q_vals))
    best_q = float(q_vals[best_idx])
    neutral_q = float(q_vals[NEUTRAL_ACTION_IDX])

    # Only apply non-zero offset when predicted reward beats neutral by a safe margin
    if best_idx != NEUTRAL_ACTION_IDX and (best_q - neutral_q) >= 0.15:
        delta = RL_ACTIONS[best_idx]
        return delta, best_idx, f"RL Contextual Policy ({delta:+.2f} | Q={best_q:.2f}, n={n_samples})"

    return 0.0, NEUTRAL_ACTION_IDX, f"RL Neutral (n={n_samples})"


def record_scan_context(
    sha256: str,
    filename: str,
    state_vec: list[float],
    raw_ml_prob: float,
    action_idx: int,
) -> None:
    """Cache recent scan telemetry so analyst feedback can compute counterfactual rewards."""
    mem = load_rl_memory()
    pending = mem["pending_contexts"]
    pending[sha256] = {
        "filename": filename,
        "state": state_vec,
        "raw_ml_prob": float(raw_ml_prob),
        "action_idx": int(action_idx),
        "seen_at": datetime.now().isoformat(timespec="seconds"),
    }
    # Cap pending cache to the most recent 200 binaries
    if len(pending) > 200:
        oldest_key = next(iter(pending))
        pending.pop(oldest_key, None)
    _atomic_write_json(RL_MEMORY_PATH, mem)


def _compute_counterfactual_rewards(raw_ml_prob: float, true_label: str) -> list[float]:
    """Compute asymmetric SOC rewards across all 5 calibration actions."""
    rewards = []
    for delta in RL_ACTIONS:
        adj = float(np.clip(raw_ml_prob + delta, 0.0, 1.0))
        if true_label == "SAFE":
            # Reward bringing false positives below 0.20; heavily penalize remaining >= 0.26
            if adj < 0.15:
                rewards.append(1.2)
            elif adj < 0.26:
                rewards.append(0.4)
            else:
                rewards.append(-2.0 * adj)
        else:  # true_label == "MALICIOUS"
            # Reward pushing threats >= 0.80; heavily penalize false negatives (< 0.75)
            if adj >= 0.80:
                rewards.append(1.5)
            elif adj >= 0.50:
                rewards.append(-1.0)
            else:
                rewards.append(-4.0)
    return rewards


def record_analyst_feedback(sha256: str, true_label: str) -> str:
    """Commit labeled transition to replay memory and run online micro-training."""
    mem = load_rl_memory()
    ctx = mem["pending_contexts"].get(sha256)
    if not ctx:
        return "RL Skipped (scan binary once first to capture state vector)"

    rewards_5d = _compute_counterfactual_rewards(ctx["raw_ml_prob"], true_label)
    transition = {
        "sha256": sha256,
        "filename": ctx["filename"],
        "label": true_label,
        "state": ctx["state"],
        "rewards": rewards_5d,
        "updated_at": datetime.now().isoformat(timespec="seconds"),
    }

    # Replace any prior feedback on the same SHA-256, then append newest at end
    buf = [t for t in mem["replay_buffer"] if t.get("sha256") != sha256]
    buf.append(transition)
    if len(buf) > 500:
        buf = buf[-500:]
    mem["replay_buffer"] = buf
    _atomic_write_json(RL_MEMORY_PATH, mem)

    # Online micro-training over replay buffer (recency-weighted)
    states = torch.tensor([t["state"] for t in buf], dtype=torch.float32)
    targets = torch.tensor([t["rewards"] for t in buf], dtype=torch.float32)
    weights = torch.linspace(0.5, 1.5, steps=len(buf)).unsqueeze(1)

    model = _load_policy()
    model.train()
    optimizer = torch.optim.Adam(model.parameters(), lr=3e-3, weight_decay=1e-4)

    final_loss = 0.0
    for _ in range(25):
        optimizer.zero_grad()
        preds = model(states)
        loss = (weights * (preds - targets) ** 2).mean()
        loss.backward()
        optimizer.step()
        final_loss = float(loss.item())

    RL_POLICY_PATH.parent.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), RL_POLICY_PATH)
    return f"RL Policy Trained ({len(buf)} sample(s) | Loss: {final_loss:.4f})"


def get_rl_stats() -> dict:
    mem = load_rl_memory()
    buf = mem["replay_buffer"]
    safe_cnt = sum(1 for t in buf if t.get("label") == "SAFE")
    mal_cnt = sum(1 for t in buf if t.get("label") == "MALICIOUS")
    return {
        "total": len(buf),
        "safe": safe_cnt,
        "malicious": mal_cnt,
        "active": len(buf) >= MIN_WARMUP_SAMPLES and RL_POLICY_PATH.exists(),
    }