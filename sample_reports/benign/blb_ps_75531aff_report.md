# Incident Triage Report: `blb_ps_75531aff.dll`
- **Timestamp:** 2026-12-02T09:25:41
- **SHA-256:** `75531aff0bf3b88c9ac4af42c12b4d3494fe7dde357521aee3e3ecd3d7b323bf`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 90,112 bytes | **Sections:** 7 (W+X: 0)
- **Max Section Entropy:** 5.181 | **Resource Entropy:** 1.134
- **Disassembled Instructions (`.text`):** 3679
- **High-Risk Win32 APIs:** `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.00% |
| ET | 0.02% |
| XGB | 0.01% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.93%** |
