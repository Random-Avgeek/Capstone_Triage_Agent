# Incident Triage Report: `Print.PrintSupport.Source_336a05aa.dll`
- **Timestamp:** 2026-12-02T09:25:38
- **SHA-256:** `336a05aa3361f7a06fd9038142e065c5d608cc3ce65515c314cd83a275ced7b8`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 442,368 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.125 | **Resource Entropy:** 1.394
- **Disassembled Instructions (`.text`):** 5543
- **High-Risk Win32 APIs:** `OpenProcess`, `IsDebuggerPresent`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 0.00% |
| ET | 0.00% |
| XGB | 0.00% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.93%** |
