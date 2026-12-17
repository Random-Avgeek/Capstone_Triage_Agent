# Security Verdict: `esbuild.exe` — **GRAY-ZONE REVIEW**
**Caution (72.0% threat confidence):** Unusual traits detected. Hold execution until verified.
**Recommended Action:** Keep quarantined or test inside an isolated sandbox before opening.

## Why This File Was Flagged (Plain-English Summary)
- **Cross-Engine Disagreement (ML High vs. Defender Clean):** Local Defender found no known signature—held in Gray-Zone Review (could be a dual-use utility or signature-evading sample).
- **Process Hijacking Behavior:** Requests Windows permissions to inject code into other running programs to hide its activity.

---

<details>
<summary><strong>Technical Forensic Appendix (Hashes, PE Headers, MITRE ATT&CK & Model Scores)</strong></summary>

- **Timestamp:** 2026-12-13T12:10:17
- **SHA-256:** `b868c8d988ffe76006c03c91f856312c312e42e2f3932a6bb56d7f4a1790c8b3`
- **Authenticode Status:** Unsigned
- **Microsoft Defender Oracle:** `CLEAN (No Threats)`
- **Dual-Engine Consensus:** `DISAGREEMENT: ML High vs. Defender Clean (Held for Review)`
- **Campaign Cluster (`ImpHash` / `Rich`):** `65892a964106b5e0c6c363fdf21975eb` / `none` (New cluster)
- **Cross-Modal Disagreement Gap:** `0.24%`
- **Active Engine:** `HYBRID` (`Hybrid Byte-1DCNN + Tabular Meta-Learner (11)`)
- **Self-Healing Calibration:** None
- **Unified YARA Shield:** Clean
- **Quarantine Vault:** `Not quarantined`
- **Synthesized YARA Rule:** `N/A` (0 FP vs. 0 benign | Mutation Survival: 0/10)

### Per-Binary Risk Attribution
- **Suspicious Win32 APIs (`3`):** `VirtualAlloc`, `SetThreadContext`, `ResumeThread`

### MITRE ATT&CK Capability Mapping
- **`T1055`**: Process Injection

### Structural & Disassembly Telemetry
- **File Size:** 9,913,856 bytes | **Sections:** 6 (W+X: 0)
- **Max Section Entropy:** 6.079 | **Resource Entropy:** 0.000
- **Disassembled Instructions (`.text`):** 8
- **High-Risk Win32 APIs:** `VirtualAlloc`, `SetThreadContext`, `ResumeThread`

### Multi-Modal Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| ET | 98.67% |
| XGB | 99.95% |
| LGBM | 100.00% |
| HGB | 100.00% |
| ResNet-MLP | 100.00% |
| Byte-1DCNN | 99.96% |
| Heuristic | 0.00% |
| **Hybrid Byte-1DCNN + Tabular Meta-Learner (11)** | **72.00%** |

</details>
