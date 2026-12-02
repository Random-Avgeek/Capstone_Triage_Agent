# Incident Triage Report: `ApplicationTargetedFeatureDatabase_713df07e.dll`
- **Timestamp:** 2026-12-02T09:25:37
- **SHA-256:** `713df07e2369df2759216b3d124aa2dfa295378d44526028a65fcb8387a0fa3f`
- **Active Engine:** `STACKED` (`Stacked Meta-Classifier (09)`)
- **Final Verdict:** **SAFE** (`0.96%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 389,120 bytes | **Sections:** 7 (W+X: 0)
- **Max Section Entropy:** 6.213 | **Resource Entropy:** 1.211
- **Disassembled Instructions (`.text`):** 4031
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| RF | 1.00% |
| ET | 0.05% |
| XGB | 0.01% |
| LGBM | 0.00% |
| HGB | 0.00% |
| ResNet-MLP | 0.00% |
| Heuristic | 0.00% |
| **Stacked Meta-Classifier (09)** | **0.96%** |
