# Incident Triage Report v3: `nmhproxy.exe`
- **Timestamp:** 2026-12-03T14:33:25
- **SHA-256:** `27352e0b5a8eac46cbdfe1af21b858e386746c64a45700fa75f567d6b989516a`
- **Authenticode Status:** Signed (`DigiCert Inc1`, 11,904 B)
- **Active Engine:** `HYBRID` (`Hybrid Byte-1DCNN + Tabular Meta-Learner (11)`)
- **Final Verdict:** **GRAY-ZONE REVIEW** (`48.35%` Threat Score)
- **Synthesized YARA Rule:** `N/A` (Validated against 0 benign binaries: 0 FP)

## Per-Binary Risk Attribution
- **Authenticode Signature Present:** `DigiCert Inc1` (`11,904` bytes)

## Structural & Disassembly Telemetry
- **File Size:** 659,072 bytes | **Sections:** 7 (W+X: 0)
- **Max Section Entropy:** 6.420 | **Resource Entropy:** 2.396
- **Disassembled Instructions (`.text`):** 4215
- **High-Risk Win32 APIs:** None detected

## Multi-Modal Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| ET | 22.90% |
| XGB | 13.05% |
| LGBM | 1.00% |
| HGB | 3.79% |
| ResNet-MLP | 95.97% |
| Byte-1DCNN | 94.68% |
| Heuristic | 0.00% |
| **Hybrid Byte-1DCNN + Tabular Meta-Learner (11)** | **48.35%** |
