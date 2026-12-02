# Incident Triage Report: `2acf55e0bf1a7d915df58c6d1dfb7253e450a7573badad8f8a8b8ea590d8ae17_2acf55e0.bin`
- **Timestamp:** 2026-12-02T09:21:53
- **SHA-256:** `2acf55e0bf1a7d915df58c6d1dfb7253e450a7573badad8f8a8b8ea590d8ae17`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **MALICIOUS** (`99.90%` Threat Score)
- **Synthesized YARA Rule:** `reports\malicious\2acf55e0bf1a7d915df58c6d1dfb7253e450a7573badad8f8a8b8ea590d8ae17_2acf55e0.yar` (Validated against 120 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 5,368,832 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.478 | **Resource Entropy:** 2.818
- **Disassembled Instructions (`.text`):** 5307
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 99.99% |
| ET | 99.71% |
| XGB | 99.97% |
| LGBM | 100.00% |
| HGB | 100.00% |
| ResNet-MLP | 100.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **99.90%** |
