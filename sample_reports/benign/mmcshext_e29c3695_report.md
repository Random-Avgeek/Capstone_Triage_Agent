# Incident Triage Report: `mmcshext_e29c3695.dll`
- **Timestamp:** 2026-12-02T09:25:28
- **SHA-256:** `e29c3695231764526b534da10f0d146451e3ebc8a0c46dbfab4b33c6aaef21cc`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.94%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 155,648 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.967 | **Resource Entropy:** 6.967
- **Disassembled Instructions (`.text`):** 5348
- **High-Risk Win32 APIs:** `VirtualAlloc`, `VirtualProtect`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.50% |
| ET | 0.00% |
| XGB | 0.01% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.94%** |
