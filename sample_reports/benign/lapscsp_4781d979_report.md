# Incident Triage Report: `lapscsp_4781d979.dll`
- **Timestamp:** 2026-12-02T09:25:28
- **SHA-256:** `4781d9796517e7244bc0cae20c0e7692a5a9975b3d4744182e42edfd29e9cfee`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.93%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 135,168 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.057 | **Resource Entropy:** 1.075
- **Disassembled Instructions (`.text`):** 5185
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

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
