# Incident Triage Report: `cryptdll_27037953.dll`
- **Timestamp:** 2026-12-02T09:25:25
- **SHA-256:** `270379539408304d72361c664b3eda03cda78765521bdc532c98e4ed403e75d9`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 93,152 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 5.916 | **Resource Entropy:** 1.089
- **Disassembled Instructions (`.text`):** 4561
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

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
