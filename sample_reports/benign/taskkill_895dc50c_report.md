# Incident Triage Report: `taskkill_895dc50c.exe`
- **Timestamp:** 2026-12-02T09:24:52
- **SHA-256:** `895dc50c303abc6ac6f6ce2af555031c121c1e5f0e48dda738a4ea7d9cd89d26`
- **Active Engine:** `CASCADE` (`Multi-Layer Cascade Gate (07)`)
- **Final Verdict:** **SAFE** (`0.00%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 118,784 bytes | **Sections:** 7 (W+X: 0)
- **Max Section Entropy:** 5.837 | **Resource Entropy:** 2.969
- **Disassembled Instructions (`.text`):** 4362
- **High-Risk Win32 APIs:** `OpenProcess`, `GetTickCount`, `Sleep`, `WSAStartup`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| Heuristic_Tier1 | 0.00% |
| LightGBM_Gate | 0.00% |
| **Multi-Layer Cascade Gate (07)** | **0.00%** |
