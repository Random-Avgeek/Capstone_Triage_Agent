# Incident Triage Report: `BioIso_adeb550c.exe`
- **Timestamp:** 2026-12-02T09:25:43
- **SHA-256:** `adeb550c74f60157aee0b4c1e785614d71f3add266f44d503ab497e741d288cb`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.98%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 874,112 bytes | **Sections:** 12 (W+X: 0)
- **Max Section Entropy:** 6.744 | **Resource Entropy:** 1.073
- **Disassembled Instructions (`.text`):** 4692
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 1.50% |
| ET | 0.02% |
| XGB | 0.01% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.98%** |
