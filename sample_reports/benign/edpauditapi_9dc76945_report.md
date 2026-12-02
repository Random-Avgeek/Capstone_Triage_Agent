# Incident Triage Report: `edpauditapi_9dc76945.dll`
- **Timestamp:** 2026-12-02T09:25:45
- **SHA-256:** `9dc76945e19dee3e673e0e78c92b5355093c7b63a37e38c82f5f4e083e0cf347`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 163,840 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.055 | **Resource Entropy:** 3.226
- **Disassembled Instructions (`.text`):** 5485
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `GetTickCount`, `Sleep`, `WSAStartup`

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
