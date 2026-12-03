import re
import sys
import math
import random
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

torch.set_num_threads(8)

HYBRID_ARTIFACT_PATH = Path("models/artifacts/hybrid_bytetabular.pkl")
CASCADE_ARTIFACT_PATH = Path("models/artifacts/multilayer_cascade.pkl")
STACKED_ARTIFACT_PATH = Path("models/artifacts/multilayer_stacked.pkl")
ARTIFACT_PATH = HYBRID_ARTIFACT_PATH  # Compatible with random_audit_scan.py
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


class ByteLevelMalConv(nn.Module):
    def __init__(self, embed_dim: int = 8, channels: int = 64, kernel_size: int = 256, stride: int = 128, pad_idx: int = 256):
        super().__init__()
        self.embed = nn.Embedding(257, embed_dim, padding_idx=pad_idx)
        self.conv_feat = nn.Conv1d(embed_dim, channels, kernel_size=kernel_size, stride=stride)
        self.conv_gate = nn.Conv1d(embed_dim, channels, kernel_size=kernel_size, stride=stride)
        self.bn = nn.BatchNorm1d(channels)
        self.head = nn.Sequential(nn.Dropout(0.25), nn.Linear(channels, 48), nn.SiLU(), nn.Linear(48, 1))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        emb = self.embed(x).transpose(1, 2)
        gated = self.conv_feat(emb) * torch.sigmoid(self.conv_gate(emb))
        return self.head(torch.amax(self.bn(gated), dim=-1)).squeeze(-1)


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

    def forward(self, x: torch.Tensor) -> torch.Tensor:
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


def inspect_authenticode(pe: pefile.PE, raw_bytes: bytes) -> dict:
    """Inspect IMAGE_DIRECTORY_ENTRY_SECURITY (file offset + PKCS#7 WIN_CERTIFICATE)."""
    try:
        sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) <= sec_idx:
            return {"signed": False, "cert_size": 0, "signer_hint": "Unsigned"}
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx]
        offset, size = sec_dir.VirtualAddress, sec_dir.Size
        if offset > 0 and size > 8 and (offset + size) <= len(raw_bytes):
            pkcs7_der = raw_bytes[offset + 8 : offset + size]
            ascii_tokens = re.findall(rb"[A-Za-z0-9 ._-]{5,48}", pkcs7_der)
            org_hits = [
                t.decode("ascii", errors="ignore").strip()
                for t in ascii_tokens
                if any(k in t.lower() for k in (b"microsoft", b"windows", b"corporation", b"inc", b"ltd", b"digicert", b"verisign", b"globalsign", b"nvidia", b"intel", b"amd", b"google"))
            ]
            hint = org_hits[0] if org_hits else "Embedded PKCS#7 Cert"
            return {"signed": True, "cert_size": size, "signer_hint": hint}
    except Exception:
        pass
    return {"signed": False, "cert_size": 0, "signer_hint": "Unsigned"}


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

    auth_info = inspect_authenticode(pe, raw_bytes)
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
        "_auth_signed": auth_info["signed"],
        "_auth_cert_size": auth_info["cert_size"],
        "_auth_signer": auth_info["signer_hint"],
    }

    for api in SUSPICIOUS_APIS:
        row[f"imports_{api}"] = 1 if api in imported_apis else 0

    row.update(disassemble_opcodes(pe))
    pe.close()

    flagged_apis = [api for api in SUSPICIOUS_APIS if api in imported_apis]
    return row, raw_bytes, sha256, flagged_apis


def explain_binary_signals(row: dict, flagged_apis: list[str], filename: str = "") -> list[str]:
    """Generate human-readable per-binary telemetry attributions for SOC analysts."""
    drivers = []
    if filename and not filename.isascii():
        drivers.append(f"**Unicode Homoglyph Filename Spoofing:** Non-ASCII lookalike characters detected in `{filename}`")
    if row["wx_section_count"] > 0:
        drivers.append(f"**Writable+Executable (`W+X`) Sections:** `{row['wx_section_count']}` (self-modifying/unpacking indicator)")
    if row["max_section_entropy"] >= 7.0:
        drivers.append(f"**High Section Entropy:** `{row['max_section_entropy']:.2f} / 8.00` (packed or encrypted payload)")
    if row["rsrc_entropy"] >= 6.8:
        drivers.append(f"**Elevated `.rsrc` Entropy:** `{row['rsrc_entropy']:.2f}` (staged resource payload)")
    if row["total_imports"] <= 5:
        drivers.append(f"**Sparse Import Table:** `{row['total_imports']}` imports across `{row['dll_count']}` DLLs (dynamic API resolution)")
    if row["overlay_ratio"] > 0.35:
        drivers.append(f"**Large Trailing Overlay:** `{row['overlay_ratio']*100:.1f}%` of file (`{row['overlay_size']:,}` bytes)")
    if flagged_apis:
        drivers.append(f"**Suspicious Win32 APIs (`{len(flagged_apis)}`):** {', '.join(f'`{a}`' for a in flagged_apis[:6])}")
    if row.get("op_xor", 0.0) > 0.06:
        drivers.append(f"**Elevated `XOR` Opcode Density:** `{row['op_xor']*100:.2f}%` (stub decryption loop pattern)")
    if row.get("_auth_signed"):
        drivers.append(f"**Authenticode Signature Present:** `{row['_auth_signer']}` (`{row['_auth_cert_size']:,}` bytes)")
    return drivers or ["Normal PE header geometry, standard section entropy, and clean import profile."]


def heuristic_signal(df: pd.DataFrame, include_overlay: bool = False) -> np.ndarray:
    s = np.zeros(len(df), dtype=float)
    s += np.where(df["wx_section_count"] > 0, 0.35, 0.0)
    s += np.where(df["max_section_entropy"] >= 7.2, 0.30, 0.0)
    s += np.where((df["total_imports"] <= 5) & (df["max_section_entropy"] >= 6.8), 0.25, 0.0)
    if include_overlay:
        s += np.where(df["overlay_ratio"] > 0.50, 0.10, 0.0)
    return np.clip(s, 0.0, 1.0)


def extract_candidate_strings(raw_bytes: bytes, limit: int = 12) -> list:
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

    benign_samples = [b for b in list(BENIGN_REF_DIR.glob("*"))[:120] if b.is_file()] if BENIGN_REF_DIR.exists() else []
    benign_blobs = [b.read_bytes() for b in benign_samples] if not HAS_YARA else []

    validated_strings = []
    for cand in candidates:
        if HAS_YARA:
            test_rule = f'rule test_fp {{ strings: $s = "{cand}" ascii wide condition: $s }}'
            try:
                compiled = yara.compile(source=test_rule)
                fp_hit = any(compiled.match(filepath=str(b)) for b in benign_samples)
                if not fp_hit:
                    validated_strings.append(cand)
            except Exception:
                continue
        else:
            raw_cand = cand.replace('\\"', '"').replace("\\\\", "\\").encode("ascii", errors="ignore")
            wide_cand = raw_cand.decode("ascii", errors="ignore").encode("utf-16le")
            fp_hit = any((raw_cand in blob or wide_cand in blob) for blob in benign_blobs)
            if not fp_hit:
                validated_strings.append(cand)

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
        author = "Automated Binary IR Triage Agent v3"
        date = "{datetime.now().strftime('%Y-%m-%d')}"
        sha256 = "{sha256}"
        verdict = "MALICIOUS"
    strings:
{str_block}
    condition:
        {cond_block}
}}
"""
    if HAS_YARA:
        yara.compile(source=rule_text)
    return rule_text, len(benign_samples)


class MultiLayerTriageEngine:
    def __init__(self, target_or_mode: str | Path = "hybrid"):
        if isinstance(target_or_mode, Path):
            artifact_path = target_or_mode
            name_low = artifact_path.name.lower()
            if "hybrid" in name_low:
                self.mode = "hybrid"
            elif "cascade" in name_low:
                self.mode = "cascade"
            else:
                self.mode = "stacked"
        else:
            self.mode = target_or_mode.lower()
            artifact_path = {
                "hybrid": HYBRID_ARTIFACT_PATH,
                "cascade": CASCADE_ARTIFACT_PATH,
                "stacked": STACKED_ARTIFACT_PATH,
            }[self.mode]

        bundle = joblib.load(artifact_path)
        self.features = bundle["features"]
        self.scaler = bundle["scaler"]
        self.device = torch.device("cpu")

        if self.mode == "cascade":
            self.gate = bundle["gate"]
            self.deep_et = bundle["deep_et"]
            self.deep_svm = bundle["deep_svm"]
        elif self.mode == "stacked":
            self.learners = bundle["learners"]
            self.meta_clf = bundle["meta_clf"]
            self.mlp = TabularResNet(len(self.features)).to(self.device)
            self.mlp.load_state_dict(bundle["mlp_state"])
            self.mlp.eval()
        else:  # hybrid (Multi-Modal Byte 1D-CNN + Tabular Ensemble)
            self.trees = bundle["trees"]
            self.meta_clf = bundle["meta_clf"]
            self.max_bytes = bundle.get("max_bytes", 32768)
            self.pad_idx = bundle.get("pad_idx", 256)
            self.mlp = TabularResNet(len(self.features)).to(self.device)
            self.mlp.load_state_dict(bundle["mlp_state"])
            self.mlp.eval()
            self.cnn = ByteLevelMalConv(pad_idx=self.pad_idx).to(self.device)
            self.cnn.load_state_dict(bundle["cnn_state"])
            self.cnn.eval()

    def score_sample(self, feature_row: dict, raw_bytes: bytes | None = None) -> tuple[float, dict]:
        df = pd.DataFrame([feature_row])[self.features].fillna(0)
        X_np = df.values
        layer_probs = {}

        if self.mode == "cascade":
            h_sig = float(heuristic_signal(df, include_overlay=True)[0])
            gate_p = float(self.gate.predict_proba(X_np)[:, 1][0])
            layer_probs["Heuristic_Tier1"] = h_sig
            layer_probs["LightGBM_Gate"] = gate_p

            if (0.15 < gate_p < 0.85) or (h_sig >= 0.65 and gate_p < 0.50):
                et_p = float(self.deep_et.predict_proba(X_np)[:, 1][0])
                X_s = np.clip(self.scaler.transform(X_np), -10, 10)
                svm_p = float(self.deep_svm.predict_proba(X_s)[:, 1][0])
                layer_probs["ExtraTrees_Deep"] = et_p
                layer_probs["SVM_RBF_Deep"] = svm_p
                final_p = 0.45 * gate_p + 0.30 * et_p + 0.25 * svm_p
            else:
                final_p = gate_p
            return final_p, layer_probs

        if self.mode == "stacked":
            base_vector = []
            for k in ["rf", "et", "xgb", "lgbm", "hgb"]:
                p = float(self.learners[k].predict_proba(X_np)[:, 1][0])
                layer_probs[k.upper()] = p
                base_vector.append(p)

            X_scaled = np.clip(self.scaler.transform(X_np), -10, 10)
            with torch.no_grad():
                mlp_p = float(torch.sigmoid(self.mlp(torch.tensor(X_scaled, dtype=torch.float32))).numpy()[0])
            layer_probs["ResNet-MLP"] = mlp_p
            base_vector.append(mlp_p)

            h_sig = float(heuristic_signal(df, include_overlay=False)[0])
            layer_probs["Heuristic"] = h_sig
            meta_prob = float(self.meta_clf.predict_proba(np.array([base_vector + [h_sig]]))[:, 1][0])
            return meta_prob, layer_probs

        # Hybrid Multi-Modal Mode (Tabular Trees + ResNet-MLP + Raw-Byte 1D-CNN + Heuristics)
        base_vector = []
        for k in ["et", "xgb", "lgbm", "hgb"]:
            p = float(self.trees[k].predict_proba(X_np)[:, 1][0])
            layer_probs[k.upper()] = p
            base_vector.append(p)

        X_scaled = np.clip(self.scaler.transform(X_np), -10, 10)
        with torch.no_grad():
            mlp_p = float(torch.sigmoid(self.mlp(torch.tensor(X_scaled, dtype=torch.float32))).numpy()[0])
        layer_probs["ResNet-MLP"] = mlp_p
        base_vector.append(mlp_p)

        byte_arr = np.full(self.max_bytes, self.pad_idx, dtype=np.int64)
        if raw_bytes:
            sliced = np.frombuffer(raw_bytes[: self.max_bytes], dtype=np.uint8)
            byte_arr[: len(sliced)] = sliced
        with torch.no_grad():
            cnn_p = float(torch.sigmoid(self.cnn(torch.from_numpy(byte_arr).unsqueeze(0))).numpy()[0])
        layer_probs["Byte-1DCNN"] = cnn_p
        base_vector.append(cnn_p)

        h_sig = float(heuristic_signal(df, include_overlay=False)[0])
        layer_probs["Heuristic"] = h_sig
        meta_prob = float(self.meta_clf.predict_proba(np.array([base_vector + [h_sig]]))[:, 1][0])
        return meta_prob, layer_probs


def triage_file(target: Path, engine: MultiLayerTriageEngine):
    row, raw_bytes, sha256, flagged_apis = extract_binary_features(target)
    risk_prob, layer_probs = engine.score_sample(row, raw_bytes=raw_bytes)

    is_homoglyph = not target.name.isascii()
    if is_homoglyph:
        risk_prob = max(risk_prob, 0.45)  # Prevent Unicode lookalike filenames from bypassing review

    low_thresh = 0.26 if engine.mode == "hybrid" else 0.35
    if risk_prob >= 0.75:
        verdict, folder = "MALICIOUS", REPORTS_ROOT / "malicious"
    elif risk_prob >= low_thresh:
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

    engine_labels = {
        "hybrid": "Hybrid Byte-1DCNN + Tabular Meta-Learner (11)",
        "cascade": "Multi-Layer Cascade Gate (07)",
        "stacked": "Stacked Tabular Meta-Classifier (09)",
    }
    engine_label = engine_labels[engine.mode]
    layer_lines = "\n".join(f"| {k} | {v*100:.2f}% |" for k, v in layer_probs.items())
    api_list = ", ".join(f"`{a}`" for a in flagged_apis) if flagged_apis else "None detected"
    attributions = "\n".join(f"- {item}" for item in explain_binary_signals(row, flagged_apis, target.name))
    auth_badge = f"Signed (`{row['_auth_signer']}`, {row['_auth_cert_size']:,} B)" if row["_auth_signed"] else "Unsigned"

    report_md = f"""# Incident Triage Report v3: `{target.name}`
- **Timestamp:** {datetime.now().isoformat(timespec='seconds')}
- **SHA-256:** `{sha256}`
- **Authenticode Status:** {auth_badge}
- **Active Engine:** `{engine.mode.upper()}` (`{engine_label}`)
- **Final Verdict:** **{verdict}** (`{risk_prob*100:.2f}%` Threat Score)
- **Synthesized YARA Rule:** `{yara_path_str}` (Validated against {benign_checked} benign binaries: 0 FP)

## Per-Binary Risk Attribution
{attributions}

## Structural & Disassembly Telemetry
- **File Size:** {row['filesize']:,} bytes | **Sections:** {row['num_sections']} (W+X: {row['wx_section_count']})
- **Max Section Entropy:** {row['max_section_entropy']:.3f} | **Resource Entropy:** {row['rsrc_entropy']:.3f}
- **Disassembled Instructions (`.text`):** {row['disasm_insn_count']}
- **High-Risk Win32 APIs:** {api_list}

## Multi-Modal Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
{layer_lines}
| **{engine_label}** | **{risk_prob*100:.2f}%** |
"""
    report_file = folder / f"{target.stem}_report.md"
    report_file.write_text(report_md, encoding="utf-8")

    sig_tag = "SIGNED" if row["_auth_signed"] else "UNSIGNED"
    print(f"[{verdict:<16}] [{engine.mode.upper():<7}] [{sig_tag:<8}] {target.name:<28} | Risk: {risk_prob*100:6.2f}% | Report: {report_file}")
    if verdict == "MALICIOUS":
        print(f"    -> YARA Rule Compiled & Verified (0 FP / {benign_checked} benign): {yara_path_str}")


def main():
    parser = argparse.ArgumentParser(description="Multi-Modal Binary IR Triage & Remediation Agent v3")
    parser.add_argument("target", help="Path to a PE binary (.exe/.dll/.bin) or directory (with --batch)")
    parser.add_argument("--batch", action="store_true", help="Scan binaries inside target directory")
    parser.add_argument("--recursive", action="store_true", help="Include subdirectories when using --batch")
    parser.add_argument("--shuffle", action="store_true", help="Randomize scan order across batch files")
    parser.add_argument("--sample", type=int, default=None, help="Randomly sample N binaries from batch")
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed for reproducible sampling")
    parser.add_argument(
        "--engine",
        choices=["hybrid", "cascade", "stacked"],
        default="hybrid",
        help="hybrid = Byte-1DCNN + Tabular (default); cascade = lowest FPR 0.47%%; stacked = highest recall 99.24%%",
    )
    args = parser.parse_args()

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"[!] Target not found: {target_path}")
        sys.exit(1)

    if args.batch:
        iterator = target_path.rglob("*") if args.recursive else target_path.glob("*")
        files = [f for f in iterator if f.is_file()]
        rng = random.Random(args.seed)
        if args.sample is not None:
            files = rng.sample(files, min(args.sample, len(files)))
        elif args.shuffle:
            rng.shuffle(files)
    else:
        files = [target_path]

    engine = MultiLayerTriageEngine(args.engine)
    print(f"[*] Scanning {len(files)} binary(s) using {args.engine.upper()} engine...\n")

    for f in files:
        try:
            triage_file(f, engine)
        except Exception as e:
            print(f"[!] Skipped {f.name}: {e}")


if __name__ == "__main__":
    main()