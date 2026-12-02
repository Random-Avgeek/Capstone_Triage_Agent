# Incident Triage Report: `accountaccessor_4f2407ab.dll`
- **Timestamp:** 2026-12-02T09:24:51
- **SHA-256:** `4f2407ab5b44579297b5ae7bec4560e5c54e1ab55dd5384fe433f19362907311`
- **Active Engine:** `CASCADE` (`Multi-Layer Cascade Gate (07)`)
- **Final Verdict:** **SAFE** (`0.00%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 303,104 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.170 | **Resource Entropy:** 3.399
- **Disassembled Instructions (`.text`):** 4682
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| Heuristic_Tier1 | 0.00% |
| LightGBM_Gate | 0.00% |
| **Multi-Layer Cascade Gate (07)** | **0.00%** |
