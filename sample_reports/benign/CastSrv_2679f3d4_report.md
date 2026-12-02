# Incident Triage Report: `CastSrv_2679f3d4.exe`
- **Timestamp:** 2026-12-02T09:24:56
- **SHA-256:** `2679f3d48fea8d629338905f02a6b02fa7061925fe30ed56aef9b9f5be3c2a11`
- **Active Engine:** `CASCADE` (`Multi-Layer Cascade Gate (07)`)
- **Final Verdict:** **SAFE** (`0.00%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 113,784 bytes | **Sections:** 9 (W+X: 0)
- **Max Section Entropy:** 6.033 | **Resource Entropy:** 2.357
- **Disassembled Instructions (`.text`):** 5812
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| Heuristic_Tier1 | 0.00% |
| LightGBM_Gate | 0.00% |
| **Multi-Layer Cascade Gate (07)** | **0.00%** |
