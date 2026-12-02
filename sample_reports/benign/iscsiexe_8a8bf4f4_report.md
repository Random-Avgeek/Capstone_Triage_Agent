# Incident Triage Report: `iscsiexe_8a8bf4f4.dll`
- **Timestamp:** 2026-12-02T09:25:43
- **SHA-256:** `8a8bf4f44f817f6cba005839f395e267e052ed7116959eac1628babda10506d1`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 188,416 bytes | **Sections:** 7 (W+X: 0)
- **Max Section Entropy:** 6.169 | **Resource Entropy:** 1.311
- **Disassembled Instructions (`.text`):** 4904
- **High-Risk Win32 APIs:** `GetTickCount`, `Sleep`, `WSAStartup`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.00% |
| ET | 0.00% |
| XGB | 0.01% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.93%** |
