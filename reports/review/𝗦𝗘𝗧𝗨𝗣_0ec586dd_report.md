# Incident Triage Report v3: `𝗦𝗘𝗧𝗨𝗣_0ec586dd.bin`
- **Timestamp:** 2026-12-03T14:56:23
- **SHA-256:** `0ec586dd6ee4b3d12d9a5da248737687ceff9f0354117548c26bf8c1582ff2e8`
- **Authenticode Status:** Signed (`DigiCert Inc1`, 10,616 B)
- **Active Engine:** `HYBRID` (`Hybrid Byte-1DCNN + Tabular Meta-Learner (11)`)
- **Final Verdict:** **GRAY-ZONE REVIEW** (`45.00%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Per-Binary Risk Attribution
- **Unicode Homoglyph Filename Spoofing:** Non-ASCII lookalike characters detected in `𝗦𝗘𝗧𝗨𝗣_0ec586dd.bin`
- **Suspicious Win32 APIs (`9`):** `VirtualAlloc`, `VirtualProtect`, `OpenProcess`, `IsDebuggerPresent`, `GetTickCount`, `Sleep`
- **Authenticode Signature Present:** `DigiCert Inc1` (`10,616` bytes)

## Structural & Disassembly Telemetry
- **File Size:** 4,191,608 bytes | **Sections:** 7 (W+X: 0)
- **Max Section Entropy:** 6.783 | **Resource Entropy:** 4.242
- **Disassembled Instructions (`.text`):** 4613
- **High-Risk Win32 APIs:** `VirtualAlloc`, `VirtualProtect`, `OpenProcess`, `IsDebuggerPresent`, `GetTickCount`, `Sleep`, `WSAStartup`, `RegSetValueExA`, `SetWindowsHookExA`

## Multi-Modal Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| ET | 39.34% |
| XGB | 8.36% |
| LGBM | 0.99% |
| HGB | 4.11% |
| ResNet-MLP | 86.94% |
| Byte-1DCNN | 13.78% |
| Heuristic | 0.00% |
| **Hybrid Byte-1DCNN + Tabular Meta-Learner (11)** | **45.00%** |
