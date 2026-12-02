# Incident Triage Report: `ifsutil_1bedc09e.dll`
- **Timestamp:** 2026-12-02T09:25:42
- **SHA-256:** `1bedc09e5a05994c84e183142732d4575b9f7cf8c3a02cde25c323fb1fe7d970`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 297,096 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.192 | **Resource Entropy:** 1.070
- **Disassembled Instructions (`.text`):** 4508
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.00% |
| ET | 0.00% |
| XGB | 0.05% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.01% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.93%** |
