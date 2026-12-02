# Incident Triage Report: `odbc32_e76b4ec2.dll`
- **Timestamp:** 2026-12-02T09:25:28
- **SHA-256:** `e76b4ec29df1aab69d51ac2f6b89e64dbd944917624756c728dc57979e5f3cdc`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`1.08%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 794,624 bytes | **Sections:** 9 (W+X: 0)
- **Max Section Entropy:** 6.319 | **Resource Entropy:** 2.600
- **Disassembled Instructions (`.text`):** 3727
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 4.00% |
| ET | 0.27% |
| XGB | 0.25% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.04% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **1.08%** |
