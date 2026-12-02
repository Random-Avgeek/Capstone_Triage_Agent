# Incident Triage Report: `WinUICohabitation_2d41cca2.dll`
- **Timestamp:** 2026-12-02T09:25:42
- **SHA-256:** `2d41cca27adad678c5cb4523383b08c2aebe918f8b0c98d0e7f3ac53f494c300`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 143,360 bytes | **Sections:** 6 (W+X: 0)
- **Max Section Entropy:** 6.101 | **Resource Entropy:** 0.000
- **Disassembled Instructions (`.text`):** 5332
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.00% |
| ET | 0.00% |
| XGB | 0.04% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.93%** |
