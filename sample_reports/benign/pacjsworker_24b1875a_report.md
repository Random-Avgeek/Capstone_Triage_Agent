# Incident Triage Report: `pacjsworker_24b1875a.exe`
- **Timestamp:** 2026-12-02T09:25:45
- **SHA-256:** `24b1875ac0e772ff502a1562091974b6c567cc8d81d04a0d7fb22ea2117b8691`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 47,664 bytes | **Sections:** 7 (W+X: 0)
- **Max Section Entropy:** 5.533 | **Resource Entropy:** 1.139
- **Disassembled Instructions (`.text`):** 1572
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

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
