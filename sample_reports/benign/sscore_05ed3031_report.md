# Incident Triage Report: `sscore_05ed3031.dll`
- **Timestamp:** 2026-12-02T09:24:54
- **SHA-256:** `05ed303180082869218fac41cb589ae2e2b4b6ec0d6672dacb41ec7ab06ed80f`
- **Active Engine:** `CASCADE` (`Multi-Layer Cascade Gate (07)`)
- **Final Verdict:** **SAFE** (`0.00%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 73,728 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 5.936 | **Resource Entropy:** 1.312
- **Disassembled Instructions (`.text`):** 929
- **High-Risk Win32 APIs:** `IsDebuggerPresent`, `Sleep`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| Heuristic_Tier1 | 0.00% |
| LightGBM_Gate | 0.00% |
| **Multi-Layer Cascade Gate (07)** | **0.00%** |
