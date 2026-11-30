# Binary Triage Report: cmd.exe

- **Classification Verdict**: `SAFE`
- **Malicious Confidence Score**: `1.00%`
- **SHA-256**: `e73fffbdd66c126d9c67dbfea5b2e22aff8b366e2d0d7b3cf4959e56c5abdecb`
- **File Size**: `261120 bytes`

---

### PE Structure & Behavioral Signals
- **Total Sections**: `6` (`.text, .data, .idata, .didat, .rsrc, .reloc`)
- **Max Section Entropy**: `6.72 / 8.00`
- **Total Imports**: `283`
- **High-Risk APIs Detected**: `IsDebuggerPresent, VirtualAlloc`

---

### Remediation Status
- No remediation signature required (File deemed safe).
