# Security Verdict: `emu8086.exe` — **GRAY-ZONE REVIEW**
**Caution (72.0% threat confidence):** Unusual traits detected. Hold execution until verified.
**Recommended Action:** Keep quarantined or test inside an isolated sandbox before opening.

## Why This File Was Flagged (Plain-English Summary)
- **Cross-Engine Disagreement (ML High vs. Defender Clean):** Local Defender found no known signature—held in Gray-Zone Review (could be a dual-use utility or signature-evading sample).
- **Mixed Structural Signals:** Its outer file headers look ordinary, but its raw internal byte patterns resemble known malware—warranting manual review.

---

<details>
<summary><strong>Technical Forensic Appendix (Hashes, PE Headers, MITRE ATT&CK & Model Scores)</strong></summary>

- **Timestamp:** 2026-12-11T20:38:52
- **SHA-256:** `dba99f7c8795df28be4b153f8e979b0c572ef825d8b70fb779609f8303a055e9`
- **Authenticode Status:** Unsigned
- **Microsoft Defender Oracle:** `CLEAN (No Threats)`
- **Dual-Engine Consensus:** `DISAGREEMENT: ML High vs. Defender Clean (Held for Review)`
- **Campaign Cluster (`ImpHash` / `Rich`):** `6efdf4d4f9b24f2068d32b3d14c3cc61` / `none` (New cluster)
- **Cross-Modal Disagreement Gap:** `78.16%`
- **Active Engine:** `HYBRID` (`Hybrid Byte-1DCNN + Tabular Meta-Learner (11)`)
- **Self-Healing Calibration:** None
- **Unified YARA Shield:** Clean
- **Quarantine Vault:** `Not quarantined`
- **Synthesized YARA Rule:** `N/A` (0 FP vs. 0 benign | Mutation Survival: 0/10)

### Per-Binary Risk Attribution
- Normal PE header geometry, standard section entropy, and clean import profile.

### MITRE ATT&CK Capability Mapping
- None mapped

### Structural & Disassembly Telemetry
- **File Size:** 2,244,608 bytes | **Sections:** 3 (W+X: 0)
- **Max Section Entropy:** 5.900 | **Resource Entropy:** 1.784
- **Disassembled Instructions (`.text`):** 699
- **High-Risk Win32 APIs:** None detected

### Multi-Modal Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
| ET | 97.33% |
| XGB | 99.92% |
| LGBM | 100.00% |
| HGB | 100.00% |
| ResNet-MLP | 100.00% |
| Byte-1DCNN | 21.29% |
| Heuristic | 0.00% |
| **Hybrid Byte-1DCNN + Tabular Meta-Learner (11)** | **72.00%** |

</details>
