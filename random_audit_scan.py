import random
import argparse
from pathlib import Path
import pandas as pd
from triage_and_remediate_v3 import (
    ARTIFACT_PATH,
    MultiLayerTriageEngine,
    extract_binary_features,
)
import warnings
warnings.filterwarning("ignore")

BENIGN_DIR = Path("data/benign")
MALICIOUS_DIR = Path("data/malicious")
OUT_CSV = Path("random_audit_3000.csv")


def sample_corpus(total_n: int, balanced: bool, seed: int | None) -> list[tuple[Path, str]]:
    rng = random.Random(seed)
    benign_files = [(f, "data/benign") for f in BENIGN_DIR.glob("*") if f.is_file()]
    malicious_files = [(f, "data/malicious") for f in MALICIOUS_DIR.glob("*.bin") if f.is_file()]

    if balanced:
        half = total_n // 2
        b_pick = rng.sample(benign_files, min(half, len(benign_files)))
        m_pick = rng.sample(malicious_files, min(total_n - len(b_pick), len(malicious_files)))
        pool = b_pick + m_pick
        rng.shuffle(pool)
        return pool

    combined = benign_files + malicious_files
    return rng.sample(combined, min(total_n, len(combined)))


def run_random_audit(sample_size: int = 3000, balanced: bool = False, seed: int | None = None):
    samples = sample_corpus(sample_size, balanced, seed)
    engine = MultiLayerTriageEngine(ARTIFACT_PATH)
    print(f"[*] Running Randomized Audit on {len(samples)} binaries (balanced={balanced}, seed={seed})...\n")

    records = []
    matches, mismatches, gray_zone, skipped = 0, 0, 0, 0

    for idx, (fpath, true_repo) in enumerate(samples, 1):
        try:
            row, raw_bytes, sha256, _ = extract_binary_features(fpath)
            meta_prob, layer_probs = engine.score_sample(row, raw_bytes=raw_bytes)
        except Exception as e:
            skipped += 1
            continue

        if meta_prob >= 0.75:
            verdict, pred_repo = "MALICIOUS", "data/malicious"
        elif meta_prob >= 0.35:
            verdict, pred_repo = "GRAY-ZONE REVIEW", "UNCERTAIN"
        else:
            verdict, pred_repo = "SAFE", "data/benign"

        if verdict == "GRAY-ZONE REVIEW":
            status = "ESCALATED"
            gray_zone += 1
        elif pred_repo == true_repo:
            status = "MATCH"
            matches += 1
        else:
            status = "MISMATCH"
            mismatches += 1
            print(f"[!] MISMATCH #{mismatches}: {fpath.name} | Repo: {true_repo} | Model: {verdict} ({meta_prob*100:.2f}%)")

        records.append({
            "filename": fpath.name,
            "sha256": sha256[:16],
            "actual_repo": true_repo,
            "model_verdict": verdict,
            "meta_risk_pct": round(meta_prob * 100, 2),
            "xgb_pct": round(layer_probs["XGB"] * 100, 2),
            "lgbm_pct": round(layer_probs["LGBM"] * 100, 2),
            "mlp_pct": round(layer_probs["ResNet-MLP"] * 100, 2),
            "audit_status": status,
            "byte_cnn_pct": round(layer_probs.get("Byte-1DCNN", 0.0) * 100, 2),
            "signed": row.get("_auth_signed", False),
        })

        if idx % 100 == 0 or idx == len(samples):
            print(f"    -> Audited [{idx}/{len(samples)}] | Matches: {matches} | Gray-Zone: {gray_zone} | Mismatches: {mismatches}")

    df_out = pd.DataFrame(records)
    df_out.to_csv(OUT_CSV, index=False)

    decided = matches + mismatches
    decided_acc = (matches / decided * 100) if decided else 0.0

    print("\n" + "=" * 75)
    print(f"RANDOMIZED 3000-BINARY AUDIT SUMMARY -> Saved to {OUT_CSV}")
    print("=" * 75)
    print(f"Total Audited      : {len(df_out)} (Skipped non-PE: {skipped})")
    print(f"Repository Matches : {matches} ({decided_acc:.2f}% accuracy on confident calls)")
    print(f"Gray-Zone Escalated: {gray_zone} (35%-75% confidence routed for manual/Ghidra review)")
    print(f"Mismatches (FP/FN) : {mismatches}")
    print("\nCross-Tabulation (Actual Repo vs. Model Verdict):")
    print(pd.crosstab(df_out["actual_repo"], df_out["model_verdict"]))
    print("=" * 75)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Random 3000-file repo vs. model verification audit")
    parser.add_argument("-n", "--num", type=int, default=3000, help="Number of random files to scan")
    parser.add_argument("--balanced", action="store_true", help="Sample 50/50 from benign and malicious folders")
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed for reproducibility")
    args = parser.parse_args()
    run_random_audit(args.num, args.balanced, args.seed)