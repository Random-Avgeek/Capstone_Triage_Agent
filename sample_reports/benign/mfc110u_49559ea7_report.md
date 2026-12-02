# Incident Triage Report: `mfc110u_49559ea7.dll`
- **Timestamp:** 2026-12-02T09:25:25
- **SHA-256:** `49559ea7183464f3564c562e7d216ce78ef1e66ac9dea2ece32dae00905f385c`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`2.82%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 5,619,784 bytes | **Sections:** 6 (W+X: 0)
- **Max Section Entropy:** 7.550 | **Resource Entropy:** 7.550
- **Disassembled Instructions (`.text`):** 4553
- **High-Risk Win32 APIs:** `VirtualProtect`, `ResumeThread`, `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 22.25% |
| ET | 8.14% |
| XGB | 2.33% |
| LGBM | 0.03% |
| HGB | 0.54% |
| ResNet-MLP | 1.93% |
| Heuristic | 30.00% |
| **Stacked Meta-Classifier (09)** | **2.82%** |
