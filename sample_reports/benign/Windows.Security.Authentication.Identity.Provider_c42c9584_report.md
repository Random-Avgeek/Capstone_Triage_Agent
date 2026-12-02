# Incident Triage Report: `Windows.Security.Authentication.Identity.Provider_c42c9584.dll`
- **Timestamp:** 2026-12-02T09:25:44
- **SHA-256:** `c42c9584199903259fb7bd8d2cab52ebbb6faea4f45fa0aea02827a3ce7c7791`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 286,720 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 5.985 | **Resource Entropy:** 1.305
- **Disassembled Instructions (`.text`):** 5541
- **High-Risk Win32 APIs:** `OpenProcess`, `IsDebuggerPresent`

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
