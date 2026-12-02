# Incident Triage Report: `1ca66abf306ccbdf59aa6e87889ae14e4d9fd339da1c3b6b24148b859dce76d1_1ca66abf.bin`
- **Timestamp:** 2026-12-02T09:21:35
- **SHA-256:** `1ca66abf306ccbdf59aa6e87889ae14e4d9fd339da1c3b6b24148b859dce76d1`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **MALICIOUS** (`99.90%` Threat Score)
- **Synthesized YARA Rule:** `reports\malicious\1ca66abf306ccbdf59aa6e87889ae14e4d9fd339da1c3b6b24148b859dce76d1_1ca66abf.yar` (Validated against 120 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 5,367,808 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.539 | **Resource Entropy:** 2.895
- **Disassembled Instructions (`.text`):** 4651
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 99.99% |
| ET | 100.00% |
| XGB | 99.99% |
| LGBM | 100.00% |
| HGB | 100.00% |
| ResNet-MLP | 100.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **99.90%** |
