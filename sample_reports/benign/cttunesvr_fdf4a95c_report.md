# Incident Triage Report: `cttunesvr_fdf4a95c.exe`
- **Timestamp:** 2026-12-02T09:25:41
- **SHA-256:** `fdf4a95c0b6a7b13412664f58cf0dd39c230a4f3dd994d6b9df3f7443551c6c6`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 65,536 bytes | **Sections:** 7 (W+X: 0)
- **Max Section Entropy:** 6.000 | **Resource Entropy:** 4.259
- **Disassembled Instructions (`.text`):** 5065
- **High-Risk Win32 APIs:** `GetTickCount`, `Sleep`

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
