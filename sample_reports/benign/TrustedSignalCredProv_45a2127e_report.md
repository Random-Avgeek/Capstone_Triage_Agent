# Incident Triage Report: `TrustedSignalCredProv_45a2127e.dll`
- **Timestamp:** 2026-12-02T09:25:38
- **SHA-256:** `45a2127eccd4388e08fe9c2293ec43b723bb33b7cbc9b8c645dfe0e59c6f5f44`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 143,360 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.081 | **Resource Entropy:** 2.126
- **Disassembled Instructions (`.text`):** 5164
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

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
