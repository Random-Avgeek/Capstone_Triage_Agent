# Incident Triage Report: `XInput1_4_07e43ffe.dll`
- **Timestamp:** 2026-12-02T09:24:53
- **SHA-256:** `07e43ffef8e83235e29c02ca31f90e53d271a568f3e19c28eb98e14303fdd69b`
- **Active Engine:** `CASCADE` (`Multi-Layer Cascade Gate (07)`)
- **Final Verdict:** **SAFE** (`0.00%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 114,688 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.151 | **Resource Entropy:** 1.331
- **Disassembled Instructions (`.text`):** 4714
- **High-Risk Win32 APIs:** `VirtualProtect`, `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| Heuristic_Tier1 | 0.00% |
| LightGBM_Gate | 0.00% |
| **Multi-Layer Cascade Gate (07)** | **0.00%** |
