import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
import numpy as np

RL_STATE_PATH = Path("reports/rl_policy_state.json")

RL_FEATURE_NAMES = [
    "bias",
    "raw_ml_prob",
    "has_authenticode",
    "is_trusted_vendor",
    "wx_section_ratio",
    "norm_max_entropy",
    "overlay_ratio",
    "disagreement_gap",
    "defender_clean",
    "defender_threat",
    "packer_flag",
    "injection_density",
    "network_density",
    "evasion_density",
    "is_homoglyph",
    "shield_hit",
]


class ContextualRLSelfHealer:
    """
    Online L2-Regularized Contextual Bandit for closed-loop PE triage calibration.
    Learns bounded probability adjustments [-0.45, +0.45] from analyst & Defender feedback.
    """

    def __init__(
        self,
        state_path: Path = RL_STATE_PATH,
        lr: float = 0.08,
        l2_reg: float = 0.02,
        max_shift: float = 0.45,
    ):
        self.state_path = Path(state_path)
        self.lr = lr
        self.l2_reg = l2_reg
        self.max_shift = max_shift
        self.dim = len(RL_FEATURE_NAMES)
        self.state = self._load_state()

    def _default_state(self) -> dict:
        return {
            "version": "v3_rl_bandit_16d",
            "feature_names": RL_FEATURE_NAMES,
            "weights": [0.0] * self.dim,
            "episodes": {},
            "total_updates": 0,
            "last_updated": None,
        }

    def _load_state(self) -> dict:
        if self.state_path.exists():
            try:
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if len(data.get("weights", [])) == self.dim:
                    data.setdefault("episodes", {})
                    data.setdefault("total_updates", 0)
                    return data
            except Exception:
                pass
        return self._default_state()

    def _save_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def encode_context(
        self,
        row: dict,
        raw_ml_prob: float,
        disagreement_gap: float = 0.0,
        defender_verdict: str = "UNAVAILABLE",
        is_homoglyph: bool = False,
        shield_hit: bool = False,
    ) -> np.ndarray:
        """Convert PE telemetry and cross-engine signals into a normalized 16-D vector."""
        vec = np.array(
            [
                1.0,  # bias
                float(np.clip(raw_ml_prob, 0.0, 1.0)),
                1.0 if (row.get("has_authenticode") or row.get("_auth_signed")) else 0.0,
                1.0 if row.get("is_trusted_vendor_hint", 0) else 0.0,
                float(np.clip(row.get("wx_section_count", 0) / 2.0, 0.0, 1.0)),
                float(np.clip(row.get("max_section_entropy", 0.0) / 8.0, 0.0, 1.0)),
                float(np.clip(row.get("overlay_ratio", 0.0), 0.0, 1.0)),
                float(np.clip(disagreement_gap, 0.0, 1.0)),
                1.0 if defender_verdict == "CLEAN" else 0.0,
                1.0 if defender_verdict == "MALICIOUS" else 0.0,
                1.0 if row.get("sig_txt_packer_flag", 0) else 0.0,
                float(np.clip(row.get("api_cluster_injection", 0) / 5.0, 0.0, 1.0)),
                float(np.clip(row.get("api_cluster_network", 0) / 4.0, 0.0, 1.0)),
                float(np.clip(row.get("api_cluster_evasion", 0) / 4.0, 0.0, 1.0)),
                1.0 if is_homoglyph else 0.0,
                1.0 if shield_hit else 0.0,
            ],
            dtype=np.float64,
        )
        return vec

    def predict_delta(self, context_vec: np.ndarray) -> tuple[float, str]:
        """Return bounded risk adjustment delta in [-0.45, +0.45] and human-readable status."""
        episodes_count = len(self.state.get("episodes", {}))
        if episodes_count == 0:
            return 0.0, "RL Policy: Square 0 (0 episodes — awaiting feedback)"

        w = np.asarray(self.state["weights"], dtype=np.float64)
        raw_margin = float(np.dot(w, context_vec))
        delta = float(self.max_shift * np.tanh(raw_margin))

        # Safety guardrail: never apply a safe discount if Defender flagged a threat or filename is spoofed
        defender_threat = context_vec[9] > 0.5
        is_homoglyph = context_vec[14] > 0.5
        if (defender_threat or is_homoglyph) and delta < 0.0:
            delta = 0.0

        delta = round(delta, 4)
        if abs(delta) < 0.005:
            return 0.0, f"RL Policy: Neutral ({episodes_count} episode(s))"
        direction = "Threat Boost" if delta > 0 else "Safe Discount"
        return delta, f"RL Policy {direction}: {delta:+.2f} ({episodes_count} episode(s))"

    def record_feedback(
        self,
        sha256: str,
        filename: str,
        context_vec: np.ndarray,
        is_malicious: bool,
        source: str = "analyst",
        replay_epochs: int = 18,
    ) -> dict:
        """
        Update replay buffer with binary reward (+1 = malicious, -1 = benign)
        and re-fit policy weights via L2-regularized gradient steps.
        """
        target = 1.0 if is_malicious else -1.0
        self.state["episodes"][sha256] = {
            "filename": filename,
            "target": target,
            "source": source,
            "context": [round(float(v), 5) for v in context_vec],
            "updated_at": datetime.now().isoformat(timespec="seconds"),
        }

        episodes = list(self.state["episodes"].values())
        X = np.asarray([ep["context"] for ep in episodes], dtype=np.float64)
        y = np.asarray([ep["target"] for ep in episodes], dtype=np.float64)

        w = np.asarray(self.state["weights"], dtype=np.float64)
        n = len(episodes)
        for _ in range(replay_epochs):
            # Smooth tanh loss gradient with L2 weight decay to prevent overfitting
            preds = np.tanh(X @ w)
            errors = preds - y
            grad = (X.T @ errors) / n + self.l2_reg * w
            w -= self.lr * grad

        self.state["weights"] = [round(float(val), 6) for val in w]
        self.state["total_updates"] = int(self.state.get("total_updates", 0)) + 1
        self.state["last_updated"] = datetime.now().isoformat(timespec="seconds")
        self._save_state()

        new_delta, note = self.predict_delta(context_vec)
        return {
            "episodes": n,
            "total_updates": self.state["total_updates"],
            "new_delta": new_delta,
            "note": note,
        }

    def get_summary(self) -> dict:
        w = self.state.get("weights", [0.0] * self.dim)
        paired = sorted(
            zip(RL_FEATURE_NAMES, w),
            key=lambda item: abs(item[1]),
            reverse=True,
        )
        return {
            "episodes": len(self.state.get("episodes", {})),
            "total_updates": self.state.get("total_updates", 0),
            "last_updated": self.state.get("last_updated"),
            "top_weights": [(name, val) for name, val in paired if abs(val) > 1e-4][:8],
        }


if __name__ == "__main__":
    # Isolated temporary self-test so production reports/rl_policy_state.json stays at Square 0
    with tempfile.TemporaryDirectory() as tmpdir:
        test_rl = ContextualRLSelfHealer(state_path=Path(tmpdir) / "test_rl.json")
        emu_ctx = test_rl.encode_context(
            row={"wx_section_count": 0, "max_section_entropy": 5.9, "overlay_ratio": 0.02},
            raw_ml_prob=0.88,
            disagreement_gap=0.78,
            defender_verdict="CLEAN",
        )
        d0, n0 = test_rl.predict_delta(emu_ctx)
        assert d0 == 0.0, f"Expected 0.0 at square 0, got {d0}"

        res = test_rl.record_feedback("dummy_sha256_emu", "emu8086.exe", emu_ctx, is_malicious=False)
        d1, n1 = test_rl.predict_delta(emu_ctx)
        assert d1 < 0.0, f"Expected negative safe discount after benign feedback, got {d1}"
        print(f"[+] Square 0 check : {n0}")
        print(f"[+] After 1 heal   : {n1} (updated score: {0.88 + d1:.2%})")
        print("[+] RL Self-Healer Step 1 self-test passed!")