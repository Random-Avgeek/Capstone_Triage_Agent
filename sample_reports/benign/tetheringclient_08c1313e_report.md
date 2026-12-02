# Incident Triage Report: `tetheringclient_08c1313e.dll`
- **Timestamp:** 2026-12-02T09:25:28
- **SHA-256:** `08c1313ee88b2ade743352e344fe784601189ff3934e41a3bb33e0b702716317`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 110,592 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 5.954 | **Resource Entropy:** 1.104
- **Disassembled Instructions (`.text`):** 4910
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.00% |
| ET | 0.00% |
| XGB | 0.00% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.93%** |
