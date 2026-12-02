# Incident Triage Report: `duser_472209b3.dll`
- **Timestamp:** 2026-12-02T09:25:24
- **SHA-256:** `472209b3072ae517de676416dcc72a550fe79c852211e510a71e119501a002f2`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 663,552 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.347 | **Resource Entropy:** 4.062
- **Disassembled Instructions (`.text`):** 4501
- **High-Risk Win32 APIs:** `VirtualAlloc`, `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.00% |
| ET | 0.19% |
| XGB | 0.03% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.93%** |
