# Incident Triage Report: `globinputhost_66387dde.dll`
- **Timestamp:** 2026-12-02T09:24:54
- **SHA-256:** `66387dde0d69ce1a9b215fa45e7758338288e8a9e7b36ff7810f0f63aec60ae5`
- **Active Engine:** `CASCADE` (`Multi-Layer Cascade Gate (07)`)
- **Final Verdict:** **SAFE** (`0.00%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** 208,896 bytes | **Sections:** 8 (W+X: 0)
- **Max Section Entropy:** 6.223 | **Resource Entropy:** 3.243
- **Disassembled Instructions (`.text`):** 4669
- **High-Risk Win32 APIs:** `IsDebuggerPresent`

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| Heuristic_Tier1 | 0.00% |
| LightGBM_Gate | 0.00% |
| **Multi-Layer Cascade Gate (07)** | **0.00%** |
