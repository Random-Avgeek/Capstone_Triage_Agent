# Incident Triage Report: `dfrgui.exe`
- **Timestamp:** 2026-12-02T09:25:45
- **SHA-256:** `987bc17c936514f42ffc3d935009bb374c22889a93c88b1f69ad4bb288e66f1f`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`1.38%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 102,912 bytes | **Sections:** 5 (W+X: 0)
- **Max Section Entropy:** 6.740 | **Resource Entropy:** 4.397
- **Disassembled Instructions (`.text`):** 16
- **High-Risk Win32 APIs:** `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 11.00% |
| ET | 0.15% |
| XGB | 0.44% |
| LGBM | 0.00% |
| HGB | 0.01% |
| ResNet-MLP | 0.03% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **1.38%** |
