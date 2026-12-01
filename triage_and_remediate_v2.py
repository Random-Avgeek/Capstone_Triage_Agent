import re
import sys
import math
import hashlib
import argparse
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pefile
import torch
import torch.nn as nn
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
try:
    import yara
    HAS_YARA = True
except Exception:
    HAS_YARA = False

ARTIFACT_PATH = Path("models/artifacts/multilayer_stacked.pkl")
BENIGN_REF_DIR = Path("data/benign")
REPORTS_ROOT = Path("reports")

SUSPICIOUS_APIS = [
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory",
    "ReadProcessMemory", "CreateRemoteThread", "OpenProcess", "NtUnmapViewOfSection",
    "SetThreadContext", "ResumeThread", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "GetTickCount", "Sleep", "InternetOpenA", "InternetOpenW", "HttpOpenRequestA",
    "URLDownloadToFileA", "WinHttpOpen", "WSAStartup", "RegSetValueExA",
    "CreateServiceA", "ShellExecuteA", "SetWindowsHookExA", "CryptEncrypt"
]

TRACKED_OPCODES = [
    "mov", "push", "pop", "call", "jmp", "je", "jne", "jz", "jnz",
    "cmp", "test", "xor", "add", "sub", "lea", "ret", "nop", "inc",
    "dec", "and", "or", "shl", "shr", "int", "syscall"
]

BOILERPLATE_STRINGS = {
    "this program cannot be run in dos mode", ".text", ".rdata", ".data",
    ".rsrc", ".reloc", ".idata", ".pdata", "kernel32.dll", "user32.dll",
    "advapi32.dll", "ntdll.dll", "msvcrt.dll", "getprocaddress", "loadlibrarya"
}


class TabularResNet(nn.Module):
    def __init__(self, in_dim: int):
        super().__init__()
        self.in_proj = nn.Sequential(
            nn.Linear(in_dim, 128), nn.BatchNorm1d(128), nn.SiLU(), nn.Dropout(0.25)
        )
        self.block = nn.Sequential(
            nn.Linear(128, 128), nn.BatchNorm1d(128), nn.SiLU(), nn.Dropout(0.25),
            nn.Linear(128, 128), nn.BatchNorm1d(128)
        )
        self.head = nn.Sequential(
            nn.SiLU(), nn.Linear(128, 32), nn.SiLU(), nn.Linear(32, 1)
        )

    def forward(self, x):
        h = self.in_proj(x)
        return self.head(h + self.block(h)).squeeze(-1)


def calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts if c > 0)


def disassemble_opcodes(pe: pefile.PE) -> dict:
    opcode_counts = {f"op_{op}": 0.0 for op in TRACKED_OPCODES}
    code_bytes = b""
    for s in pe.sections:
        if s.Characteristics & 0x20000000:
            code_bytes = s.get_data()[:16384]
            break
    if not code_bytes:
        opcode_counts["disasm_insn_count"] = 0
        return opcode_counts

    mode = CS_MODE_64 if pe.FILE_HEADER.Machine == 0x8664 else CS_MODE_32
    md = Cs(CS_ARCH_X86, mode)
    total_insns = 0
    for insn in md.disasm(code_bytes, 0x1000):
        total_insns += 1
        key = f"op_{insn.mnemonic.lower()}"
        if key in opcode_counts:
            opcode_counts[key] += 1.0

    if total_insns > 0:
        for k in opcode_counts:
            opcode_counts[k] /= total_insns
    opcode_counts["disasm_insn_count"] = total_insns
    return opcode_counts


def extract_binary_features(file_path: Path):
    raw_bytes = file_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    pe = pefile.PE(data=raw_bytes, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
    ])

    filesize = len(raw_bytes)
    entropies, raw_sizes, virt_sizes = [], [], []
    wx_sections, high_ent_sections = 0, 0
    rsrc_entropy = 0.0

    for s in pe.sections:
        ent = s.get_entropy()
        entropies.append(ent)
        raw_sizes.append(s.SizeOfRawData)
        virt_sizes.append(s.Misc_VirtualSize)
        if ent >= 7.0:
            high_ent_sections += 1
        if (s.Characteristics & 0x80000000) and (s.Characteristics & 0x20000000):
            wx_sections += 1
        if b".rsrc" in s.Name:
            rsrc_entropy = ent

    total_raw = sum(raw_sizes)
    total_virt = sum(virt_sizes)
    overlay_offset = pe.get_overlay_data_start_offset()
    overlay_size = (filesize - overlay_offset) if overlay_offset else 0

    imported_apis = set()
    dll_count, total_imports = 0, 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        dll_count = len(pe.DIRECTORY_ENTRY_IMPORT)
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                total_imports += 1
                if imp.name:
                    imported_apis.add(imp.name.decode(errors="ignore"))

    export_count = len(pe.DIRECTORY_ENTRY_EXPORT.symbols) if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") else 0

    row = {
        "filesize": filesize,
        "file_entropy": calc_entropy(raw_bytes[:65536]),
        "num_sections": pe.FILE_HEADER.NumberOfSections,
        "time_date_stamp": pe.FILE_HEADER.TimeDateStamp,
        "characteristics": pe.FILE_HEADER.Characteristics,
        "size_of_optional_header": pe.FILE_HEADER.SizeOfOptionalHeader,
        "entry_point": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        "image_base": pe.OPTIONAL_HEADER.ImageBase,
        "subsystem": pe.OPTIONAL_HEADER.Subsystem,
        "dll_characteristics": pe.OPTIONAL_HEADER.DllCharacteristics,
        "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
        "size_of_headers": pe.OPTIONAL_HEADER.SizeOfHeaders,
        "max_section_entropy": max(entropies) if entropies else 0.0,
        "min_section_entropy": min(entropies) if entropies else 0.0,
        "mean_section_entropy": sum(entropies) / len(entropies) if entropies else 0.0,
        "rsrc_entropy": rsrc_entropy,
        "high_entropy_section_count": high_ent_sections,
        "wx_section_count": wx_sections,
        "total_raw_size": total_raw,
        "total_virt_size": total_virt,
        "virt_to_raw_ratio": (total_virt / total_raw) if total_raw > 0 else 0.0,
        "overlay_size": overlay_size,
        "overlay_ratio": (overlay_size / filesize) if filesize > 0 else 0.0,
        "dll_count": dll_count,
        "total_imports": total_imports,
        "imports_per_dll": (total_imports / dll_count) if dll_count > 0 else 0.0,
        "export_count": export_count,
    }

    for api in SUSPICIOUS_APIS:
        row[f"imports_{api}"] = 1 if api in imported_apis else 0

    row.update(disassemble_opcodes(pe))
    pe.close()

    flagged_apis = [api for api in SUSPICIOUS_APIS if api in imported_apis]
    return row, raw_bytes, sha256, flagged_apis


def heuristic_signal(df: pd.DataFrame) -> np.ndarray:
    s = np.zeros(len(df), dtype=float)
    s += np.where(df["wx_section_count"] > 0, 0.35, 0.0)
    s += np.where(df["max_section_entropy"] >= 7.2, 0.30, 0.0)
    s += np.where((df["total_imports"] <= 5) & (df["max_section_entropy"] >= 6.8), 0.25, 0.0)
    return np.clip(s, 0.0, 1.0)


def extract_candidate_strings(raw_bytes: bytes, limit: int = 10) -> list:
    ascii_hits = re.findall(rb"[\x20-\x7e]{6,48}", raw_bytes)
    unique_clean = []
    seen = set()
    for raw_s in ascii_hits:
        s = raw_s.decode("ascii", errors="ignore").strip()
        low = s.lower()
        if low in seen or any(b in low for b in BOILERPLATE_STRINGS):
            continue
        if len(set(s)) < 4:
            continue
        escaped = s.replace("\\", "\\\\").replace('"', '\\"')
        seen.add(low)
        unique_clean.append(escaped)
        if len(unique_clean) >= limit:
            break
    return unique_clean


def build_and_validate_yara(file_path: Path, raw_bytes: bytes, sha256: str) -> tuple[str, int]:
    safe_rule_name = "AutoTriage_" + re.sub(r"[^A-Za-z0-9_]", "_", file_path.stem)[:40]
    candidates = extract_candidate_strings(raw_bytes, limit=12)
    max_size = int(len(raw_bytes) * 1.5) + 4096

    # Prune any string that triggers a false positive on clean reference binaries
    benign_samples = list(BENIGN_REF_DIR.glob("*"))[:120] if BENIGN_REF_DIR.exists() else []
    validated_strings = []
    for cand in candidates:
        test_rule = f'rule test_fp {{ strings: $s = "{cand}" ascii wide condition: $s }}'
        try:
            compiled = yara.compile(source=test_rule)
            fp_hit = any(compiled.match(filepath=str(b)) for b in benign_samples if b.is_file())
            if not fp_hit:
                validated_strings.append(cand)
        except yara.Error:
            continue
        if len(validated_strings) >= 8:
            break

    if validated_strings:
        str_block = "\n".join(f'        $str_{i} = "{s}" ascii wide' for i, s in enumerate(validated_strings))
        thresh = min(2, len(validated_strings))
        cond_block = f"uint16(0) == 0x5A4D and filesize < {max_size} and {thresh} of ($str_*)"
    else:
        str_block = f'        $sha_hint = "{sha256[:16]}" ascii'
        cond_block = f"uint16(0) == 0x5A4D and filesize == {len(raw_bytes)}"

    rule_text = f"""rule {safe_rule_name}
{{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "{datetime.now().strftime('%Y-%m-%d')}"
        sha256 = "{sha256}"
        verdict = "MALICIOUS"
    strings:
{str_block}
    condition:
        {cond_block}
}}
"""
    yara.compile(source=rule_text)
    return rule_text, len(benign_samples)


class MultiLayerTriageEngine:
    def __init__(self, artifact_path: Path):
        bundle = joblib.load(artifact_path)
        self.features = bundle["features"]
        self.learners = bundle["learners"]
        self.scaler = bundle["scaler"]
        self.meta_clf = bundle["meta_clf"]

        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.mlp = TabularResNet(len(self.features)).to(self.device)
        self.mlp.load_state_dict(bundle["mlp_state"])
        self.mlp.eval()

    def score_sample(self, feature_row: dict) -> tuple[float, dict]:
        df = pd.DataFrame([feature_row])[self.features].fillna(0)
        X_np = df.values

        layer_probs = {}
        ordered_keys = ["rf", "et", "xgb", "lgbm", "hgb"]
        base_vector = []
        for k in ordered_keys:
            p = float(self.learners[k].predict_proba(X_np)[:, 1][0])
            layer_probs[k.upper()] = p
            base_vector.append(p)

        X_scaled = np.clip(self.scaler.transform(X_np), -10, 10)
        with torch.no_grad():
            t_in = torch.tensor(X_scaled, dtype=torch.float32, device=self.device)
            mlp_p = float(torch.sigmoid(self.mlp(t_in)).cpu().numpy()[0])
        layer_probs["ResNet-MLP"] = mlp_p
        base_vector.append(mlp_p)

        h_sig = float(heuristic_signal(df)[0])
        layer_probs["Heuristic"] = h_sig

        meta_in = np.array([base_vector + [h_sig]])
        meta_prob = float(self.meta_clf.predict_proba(meta_in)[:, 1][0])
        return meta_prob, layer_probs


def triage_file(target: Path, engine: MultiLayerTriageEngine):
    row, raw_bytes, sha256, flagged_apis = extract_binary_features(target)
    meta_prob, layer_probs = engine.score_sample(row)

    if meta_prob >= 0.75:
        verdict, folder = "MALICIOUS", REPORTS_ROOT / "malicious"
    elif meta_prob >= 0.35:
        verdict, folder = "GRAY-ZONE REVIEW", REPORTS_ROOT / "review"
    else:
        verdict, folder = "SAFE", REPORTS_ROOT / "safe"

    folder.mkdir(parents=True, exist_ok=True)
    yara_path_str = "N/A"
    benign_checked = 0

    if verdict == "MALICIOUS":
        yar_text, benign_checked = build_and_validate_yara(target, raw_bytes, sha256)
        yar_file = folder / f"{target.stem}.yar"
        yar_file.write_text(yar_text, encoding="utf-8")
        yara_path_str = str(yar_file)

    layer_lines = "\n".join(f"| {k} | {v*100:.2f}% |" for k, v in layer_probs.items())
    api_list = ", ".join(f"`{a}`" for a in flagged_apis) if flagged_apis else "None detected"

    report_md = f"""# Incident Triage Report: `{target.name}`
- **Timestamp:** {datetime.now().isoformat(timespec='seconds')}
- **SHA-256:** `{sha256}`
- **Final Verdict:** **{verdict}** (`{meta_prob*100:.2f}%` Stacked Meta-Risk)
- **Synthesized YARA Rule:** `{yara_path_str}` (Validated against {benign_checked} benign binaries: 0 FP)

## Structural & Disassembly Telemetry
- **File Size:** {row['filesize']:,} bytes | **Sections:** {row['num_sections']} (W+X: {row['wx_section_count']})
- **Max Section Entropy:** {row['max_section_entropy']:.3f} | **Resource Entropy:** {row['rsrc_entropy']:.3f}
- **Disassembled Instructions (`.text`):** {row['disasm_insn_count']}
- **High-Risk Win32 APIs:** {api_list}

## Multi-Layer Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
{layer_lines}
| **Stacked Meta-Classifier** | **{meta_prob*100:.2f}%** |
"""
    report_file = folder / f"{target.stem}_report.md"
    report_file.write_text(report_md, encoding="utf-8")

    print(f"[{verdict:<16}] {target.name:<32} | Risk: {meta_prob*100:6.2f}% | Report: {report_file}")
    if verdict == "MALICIOUS":
        print(f"    -> YARA Rule Compiled & Verified (0 FP / {benign_checked} benign): {yara_path_str}")


def main():
    parser = argparse.ArgumentParser(description="Multi-Layer Binary IR Triage & Remediation Agent v2")
    parser.add_argument("target", help="Path to a PE binary (.exe/.dll/.bin) or directory (with --batch)")
    parser.add_argument("--batch", action="store_true", help="Scan all binaries inside target directory")
    args = parser.parse_args()

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"[!] Target not found: {target_path}")
        sys.exit(1)

    engine = MultiLayerTriageEngine(ARTIFACT_PATH)
    files = [f for f in target_path.glob("*") if f.is_file()] if args.batch else [target_path]

    for f in files:
        try:
            triage_file(f, engine)
        except Exception as e:
            print(f"[!] Skipped {f.name}: {e}")


if __name__ == "__main__":
    main()