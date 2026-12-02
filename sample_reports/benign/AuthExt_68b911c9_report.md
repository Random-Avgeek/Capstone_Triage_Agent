# Incident Triage Report: `AuthExt_68b911c9.dll`
- **Timestamp:** 2026-12-02T09:25:25
- **SHA-256:** `68b911c98cdc0be4b62c4a57b411e359f3d0263901ae8bf5817035393e557fc9`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 110,592 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.093 | **Resource Entropy:** 3.331
- **Disassembled Instructions (`.text`):** 5191
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.00% |
| ET | 0.02% |
| XGB | 0.00% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.93%** |
