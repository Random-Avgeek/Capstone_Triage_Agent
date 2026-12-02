# Incident Triage Report: `ONBttnIE_2ee0a9d0.bin`
- **Timestamp:** 2026-12-02T09:17:50
- **SHA-256:** `2ee0a9d07d11534b37a6f801dbd9c2c962d8f154eb3f9f1a2a0e40207229aa01`
- **Active Engine:** `CASCADE` (`Multi-Layer Cascade Gate (07)`)
- **Final Verdict:** **MALICIOUS** (`100.00%` Threat Score)
- **Synthesized YARA Rule:** `reports\malicious\ONBttnIE_2ee0a9d0.yar` (Validated against 120 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 803,728 bytes | **Sections:** 6 (W+X: 0)
- **Max Section Entropy:** 6.897 | **Resource Entropy:** 5.661
- **Disassembled Instructions (`.text`):** 4303
- **High-Risk Win32 APIs:** `VirtualAlloc`, `VirtualProtect`, `OpenProcess`, `IsDebuggerPresent`, `GetTickCount`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| Heuristic_Tier1 | 0.00% |
| LightGBM_Gate | 100.00% |
| **Multi-Layer Cascade Gate (07)** | **100.00%** |
