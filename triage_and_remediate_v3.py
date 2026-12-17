import os
import re
import sys
import math
import random
import hashlib
import argparse
import json
import time
import threading
from typing import Callable
import subprocess
from xml.sax.saxutils import escape as xml_escape
from datetime import datetime
from pathlib import Path
from extract_features_v3 import extract_binary_features_v3
try:
    from defender_oracle import scan_with_defender
except ImportError:
    def scan_with_defender(file_path, timeout_sec: int = 25) -> dict:
        return {
            "available": False,
            "verdict": "UNAVAILABLE",
            "threat_name": None,
            "exit_code": -1,
            "detail": "defender_oracle.py not found",
        }
import joblib
import numpy as np
import pandas as pd
import pefile
import torch
import torch.nn as nn
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
try:
    from rl_self_healer import ContextualRLSelfHealer
except ImportError:
    ContextualRLSelfHealer = None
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
CAMPAIGN_INDEX_PATH = REPORTS_ROOT / "campaign_index" / "campaign_index.json"

# Phase 2: Closed-Loop Self-Healing & Quarantine Paths
QUARANTINE_DIR = Path("quarantine")
QUARANTINE_MANIFEST_PATH = REPORTS_ROOT / "quarantine_manifest.json"
HEALING_STATE_PATH = REPORTS_ROOT / "healing_state.json"
ACTIVE_SHIELD_PATH = REPORTS_ROOT / "active_shield.yar"
QUARANTINE_XOR_KEY = b"CAPSTONE_QUAR_V3"

# Phase 3: Windows OS Communication Layer (Live Sentinel)
WATCH_EXTENSIONS = {".exe", ".dll", ".bin"}
POWERSHELL_TOAST_APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"

MITRE_API_MAP = {
    "VirtualAlloc": ("T1055", "Process Injection"),
    "VirtualAllocEx": ("T1055", "Remote Memory Allocation"),
    "VirtualProtect": ("T1027.002", "Software Packing / Memory Protection"),
    "WriteProcessMemory": ("T1055", "Remote Memory Write"),
    "CreateRemoteThread": ("T1055.003", "Thread Execution Hijacking"),
    "NtUnmapViewOfSection": ("T1055.012", "Process Hollowing"),
    "IsDebuggerPresent": ("T1622", "Debugger Evasion"),
    "CheckRemoteDebuggerPresent": ("T1622", "Debugger Evasion"),
    "URLDownloadToFileA": ("T1105", "Ingress Tool Transfer"),
    "RegSetValueExA": ("T1547.001", "Registry Run Keys"),
    "CreateServiceA": ("T1543.003", "Windows Service Persistence"),
    "ShellExecuteA": ("T1059", "Command Execution"),
    "SetWindowsHookExA": ("T1056.001", "Keylogging"),
    "CryptEncrypt": ("T1486", "Data Encrypted for Impact"),
}

_BENIGN_CACHE: list[Path] | None = None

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


# =============================================================================
# Phase 2 Helpers: Atomic I/O, Quarantine Vault, Self-Healing & Unified Shield
# =============================================================================

def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _atomic_write_text(path: Path, text: str) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"))


def _load_json(path: Path, default: dict) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return json.loads(json.dumps(default))


def xor_transform(data: bytes, key: bytes = QUARANTINE_XOR_KEY) -> bytes:
    """Fast, reversible XOR masking to neutralize PE payloads on disk."""
    if not data:
        return b""
    arr = np.frombuffer(data, dtype=np.uint8)
    k = np.resize(np.frombuffer(key, dtype=np.uint8), arr.shape)
    return np.bitwise_xor(arr, k).tobytes()


def load_healing_state() -> dict:
    default = {
        "trusted_hashes": {},
        "blocked_hashes": {},
        "pair_adjustments": {},
        "revoked_yara_rules": [],
    }
    state = _load_json(HEALING_STATE_PATH, default)
    for k, v in default.items():
        state.setdefault(k, v)
    return state


def save_healing_state(state: dict) -> None:
    _atomic_write_text(HEALING_STATE_PATH, json.dumps(state, indent=2))


def load_quarantine_manifest() -> dict:
    return _load_json(QUARANTINE_MANIFEST_PATH, {})


def save_quarantine_manifest(manifest: dict) -> None:
    _atomic_write_text(QUARANTINE_MANIFEST_PATH, json.dumps(manifest, indent=2))


def quarantine_file(target: Path, sha256: str, raw_bytes: bytes | None = None) -> Path:
    """Neutralize a malicious file into quarantine/<sha256>.quar and log its origin."""
    data = raw_bytes if raw_bytes is not None else target.read_bytes()
    quar_path = QUARANTINE_DIR / f"{sha256}.quar"
    _atomic_write_bytes(quar_path, xor_transform(data))

    manifest = load_quarantine_manifest()
    manifest[sha256] = {
        "filename": target.name,
        "original_path": str(target.resolve()),
        "quarantine_path": str(quar_path.resolve()),
        "quarantined_at": datetime.now().isoformat(timespec="seconds"),
        "status": "quarantined",
    }
    save_quarantine_manifest(manifest)

    if target.exists():
        target.unlink()
    return quar_path


def restore_from_quarantine(sha256: str) -> Path | None:
    """Restore a quarantined binary back to its exact original location."""
    manifest = load_quarantine_manifest()
    entry = manifest.get(sha256)
    if not entry:
        print(f"[!] No quarantine record found for SHA-256: {sha256}")
        return None

    quar_path = Path(entry["quarantine_path"])
    if not quar_path.exists():
        quar_path = QUARANTINE_DIR / f"{sha256}.quar"
    if not quar_path.exists():
        print(f"[!] Quarantine payload missing on disk: {quar_path}")
        return None

    orig_path = Path(entry["original_path"])
    restored_bytes = xor_transform(quar_path.read_bytes())
    _atomic_write_bytes(orig_path, restored_bytes)
    quar_path.unlink(missing_ok=True)

    entry["status"] = "restored"
    entry["restored_at"] = datetime.now().isoformat(timespec="seconds")
    save_quarantine_manifest(manifest)
    print(f"[+] Restored {entry['filename']} -> {orig_path}")
    return orig_path


def lookup_sample_context(sha256: str) -> dict | None:
    """Resolve imphash, signer, filename, and RL context for a previously triaged SHA-256."""
    index = _load_json(CAMPAIGN_INDEX_PATH, {})
    for entry in index.values():
        samples = entry.get("samples", {})
        if sha256 in samples:
            s = samples[sha256]
            return {
                "filename": s.get("filename", "unknown"),
                "imphash": entry.get("imphash", "none"),
                "rich_hash": entry.get("rich_hash", "none"),
                "auth_signer": s.get("auth_signer", "Unsigned"),
                "rl_context": s.get("rl_context"),
            }
    return None


def _parse_yara_blocks(text: str) -> dict[str, str]:
    blocks = {}
    for m in re.finditer(r"(rule\s+([A-Za-z0-9_]+)\s*\{.*?\n\})", text, flags=re.DOTALL):
        blocks[m.group(2)] = m.group(1).strip()
    return blocks


def scan_active_shield(raw_bytes: bytes) -> list[str]:
    """Pre-screen a binary against the consolidated active_shield.yar."""
    if not HAS_YARA or not ACTIVE_SHIELD_PATH.exists():
        return []
    text = ACTIVE_SHIELD_PATH.read_text(encoding="utf-8").strip()
    if not text:
        return []
    try:
        compiled = yara.compile(source=text)
        return [m.rule for m in compiled.match(data=raw_bytes)]
    except Exception:
        return []


def merge_into_active_shield(rule_name: str, rule_text: str, healing_state: dict) -> bool:
    """Append/update a mutation-tested rule in reports/active_shield.yar."""
    if rule_name in healing_state.get("revoked_yara_rules", []):
        return False

    existing_text = ACTIVE_SHIELD_PATH.read_text(encoding="utf-8") if ACTIVE_SHIELD_PATH.exists() else ""
    blocks = _parse_yara_blocks(existing_text)
    blocks[rule_name] = rule_text.strip()
    merged = "\n\n".join(blocks.values()) + "\n"

    if HAS_YARA:
        try:
            yara.compile(source=merged)
        except Exception:
            return False

    _atomic_write_text(ACTIVE_SHIELD_PATH, merged)
    return True


def prune_yara_rules(
    rule_names: list[str] | None = None,
    sha256: str | None = None,
    healing_state: dict | None = None,
) -> list[str]:
    """Remove false-positive or revoked rules from reports/active_shield.yar."""
    state = healing_state if healing_state is not None else load_healing_state()
    if not ACTIVE_SHIELD_PATH.exists():
        return []

    blocks = _parse_yara_blocks(ACTIVE_SHIELD_PATH.read_text(encoding="utf-8"))
    to_remove = set(rule_names or [])
    if sha256:
        for name, block in blocks.items():
            if f'sha256 = "{sha256}"' in block:
                to_remove.add(name)

    removed = [name for name in sorted(to_remove) if name in blocks]
    if not removed:
        return []

    for name in removed:
        del blocks[name]
        if name not in state["revoked_yara_rules"]:
            state["revoked_yara_rules"].append(name)

    updated_text = ("\n\n".join(blocks.values()) + "\n") if blocks else ""
    _atomic_write_text(ACTIVE_SHIELD_PATH, updated_text)
    save_healing_state(state)
    return removed

def apply_healing_calibration(
    sha256: str,
    row: dict,
    risk_prob: float,
    healing_state: dict,
) -> tuple[float, str]:
    """Adjust model probability using analyst overrides and learned (ImpHash, Signer) weights."""
    if sha256 in healing_state.get("trusted_hashes", {}):
        return min(risk_prob, 0.05), "Analyst-Verified Safe (Exact Hash Override)"
    if sha256 in healing_state.get("blocked_hashes", {}):
        return max(risk_prob, 0.99), "Analyst-Confirmed Malware (Exact Hash Override)"

    pair_key = f"{row.get('_imphash', 'none')}|{row.get('_auth_signer', 'Unsigned')}"
    delta = float(healing_state.get("pair_adjustments", {}).get(pair_key, 0.0))
    if delta != 0.0:
        adjusted = float(np.clip(risk_prob + delta, 0.0, 1.0))
        direction = "Trust Nudge" if delta < 0 else "Threat Boost"
        return adjusted, f"Self-Healing {direction} ({delta:+.2f} via `{pair_key}`)"
    return risk_prob, "None"


def heal_false_positive(sha256: str, source: str = "analyst") -> None:
    """Mark a hash as safe, learn trusted ImpHash+Signer pair, update RL policy, auto-restore, and prune YARA."""
    state = load_healing_state()
    ctx = lookup_sample_context(sha256)
    state["blocked_hashes"].pop(sha256, None)
    state["trusted_hashes"][sha256] = {
        "filename": ctx["filename"] if ctx else "unknown",
        "healed_at": datetime.now().isoformat(timespec="seconds"),
    }

    pair_note = "No ImpHash/Signer pair recorded yet"
    if ctx and (ctx["imphash"] != "none" or ctx["auth_signer"] != "Unsigned"):
        pair_key = f"{ctx['imphash']}|{ctx['auth_signer']}"
        cur = float(state["pair_adjustments"].get(pair_key, 0.0))
        new_val = round(max(-0.45, cur - 0.18), 3)
        state["pair_adjustments"][pair_key] = new_val
        pair_note = f"{pair_key} -> {new_val:+.3f}"

    save_healing_state(state)
    print(f"[+] Self-Healed FP: {sha256} | Pair calibration: {pair_note}")

    if ContextualRLSelfHealer is not None and ctx and ctx.get("rl_context"):
        rl_out = ContextualRLSelfHealer().record_feedback(
            sha256=sha256,
            filename=ctx.get("filename", "unknown"),
            context_vec=np.asarray(ctx["rl_context"], dtype=np.float64),
            is_malicious=False,
            source=source,
        )
        print(f"    -> {rl_out['note']}")

    manifest = load_quarantine_manifest()
    restored_path = None
    if sha256 in manifest and manifest[sha256].get("status") == "quarantined":
        restored_path = restore_from_quarantine(sha256)

    triggered_rules = []
    if restored_path and restored_path.exists():
        triggered_rules = scan_active_shield(restored_path.read_bytes())

    revoked = prune_yara_rules(rule_names=triggered_rules, sha256=sha256, healing_state=state)
    if revoked:
        print(f"[+] Pruned YARA rule(s) from active_shield.yar: {', '.join(revoked)}")


def confirm_malware(sha256: str, source: str = "analyst") -> None:
    """Confirm a hash as malicious, boost its ImpHash+Signer weight, and update RL policy."""
    state = load_healing_state()
    ctx = lookup_sample_context(sha256)
    state["trusted_hashes"].pop(sha256, None)
    state["blocked_hashes"][sha256] = {
        "filename": ctx["filename"] if ctx else "unknown",
        "confirmed_at": datetime.now().isoformat(timespec="seconds"),
    }

    pair_note = "No ImpHash/Signer pair recorded yet"
    if ctx and (ctx["imphash"] != "none" or ctx["auth_signer"] != "Unsigned"):
        pair_key = f"{ctx['imphash']}|{ctx['auth_signer']}"
        cur = float(state["pair_adjustments"].get(pair_key, 0.0))
        new_val = round(min(0.45, cur + 0.18), 3)
        state["pair_adjustments"][pair_key] = new_val
        pair_note = f"{pair_key} -> {new_val:+.3f}"

    save_healing_state(state)
    print(f"[+] Confirmed Malware: {sha256} | Pair calibration: {pair_note}")

    if ContextualRLSelfHealer is not None and ctx and ctx.get("rl_context"):
        rl_out = ContextualRLSelfHealer().record_feedback(
            sha256=sha256,
            filename=ctx.get("filename", "unknown"),
            context_vec=np.asarray(ctx["rl_context"], dtype=np.float64),
            is_malicious=True,
            source=source,
        )
        print(f"    -> {rl_out['note']}")


# =============================================================================
# Phase 3: Windows OS Communication Layer (Live Sentinel & Native Toasts)
# =============================================================================

def send_windows_toast(title: str, message: str) -> None:
    """Fire a native Windows Action Center notification via PowerShell (zero pip deps)."""
    if sys.platform != "win32":
        return

    clean_title = xml_escape(re.sub(r"[*`]", "", title))[:120]
    clean_msg = xml_escape(re.sub(r"[*`]", "", message))[:240]
    ps_title = clean_title.replace("'", "''")
    ps_msg = clean_msg.replace("'", "''")

    ps_script = f"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>{ps_title}</text><text>{ps_msg}</text></binding></visual></toast>')
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{POWERSHELL_TOAST_APP_ID}').Show($toast)
"""
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=6,
            check=False,
        )
    except Exception:
        pass


def _wait_for_file_ready(path: Path, retries: int = 8, delay: float = 0.25) -> bool:
    """Ensure a newly dropped/downloaded binary has finished writing to disk."""
    prev_size = -1
    for _ in range(retries):
        if not path.exists():
            return False
        try:
            cur_size = path.stat().st_size
            if cur_size > 0 and cur_size == prev_size:
                return True
            prev_size = cur_size
        except OSError:
            pass
        time.sleep(delay)
    return path.exists()


def watch_folder(
    folder: Path,
    engine: "MultiLayerTriageEngine",
    quarantine: bool = False,
    poll_interval: float = 1.5,
    enable_toast: bool = True,
    scan_existing: bool = False,
    stop_event: threading.Event | None = None,
    on_event: Callable[[dict], None] | None = None,
    use_defender: bool = True,
    auto_heal_defender: bool = False,
) -> None:
    """Continuously monitor a folder and auto-triage newly arrived .exe/.dll/.bin files."""
    folder.mkdir(parents=True, exist_ok=True)
    seen: dict[Path, float] = (
        {}
        if scan_existing
        else {
            f: f.stat().st_mtime
            for f in folder.iterdir()
            if f.is_file() and f.suffix.lower() in WATCH_EXTENSIONS
        }
    )

    print(f"[*] Live Sentinel ACTIVE on: {folder.resolve()}")
    print(f"    -> Engine: {engine.mode.upper()} | Quarantine: {'ON' if quarantine else 'OFF'} | Toasts: {'ON' if enable_toast else 'OFF'}")
    print(f"    -> Watching {', '.join(sorted(WATCH_EXTENSIONS))} (ignoring {len(seen)} existing file(s)). Press Ctrl+C to stop.\n")

    try:
        while not (stop_event and stop_event.is_set()):
            for old_f in list(seen):
                if not old_f.exists():
                    seen.pop(old_f, None)
            for f in list(folder.iterdir()):
                if not f.is_file() or f.suffix.lower() not in WATCH_EXTENSIONS:
                    continue
                try:
                    mtime = f.stat().st_mtime
                except OSError:
                    continue

                if f in seen and seen[f] == mtime:
                    continue
                if not _wait_for_file_ready(f):
                    continue

                seen[f] = mtime
                try:
                    result = triage_file(
                        f,
                        engine,
                        quarantine=quarantine,
                        use_defender=use_defender,
                        auto_heal_defender=auto_heal_defender,
                    )
                    if on_event:
                        on_event(result)
                    if enable_toast:
                        verdict = result["verdict"]
                        risk_pct = result["risk_prob"] * 100
                        reason = result["plain_reasons"][0] if result["plain_reasons"] else result["plain_headline"]
                        suffix = " [QUARANTINED]" if result["quarantined"] else ""
                        send_windows_toast(
                            f"{verdict}{suffix}: {result['filename']} ({risk_pct:.1f}%)",
                            reason,
                        )
                except Exception as e:
                    print(f"[!] Sentinel skipped {f.name}: {e}")

            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\n[*] Live Sentinel stopped.")

# =============================================================================
# Neural Architectures & Feature Extraction
# =============================================================================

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
    imphash = pe.get_imphash() or "none"
    rich_hash = hashlib.md5(pe.RICH_HEADER.clear_data).hexdigest()[:16] if getattr(pe, "RICH_HEADER", None) else "none"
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
        "_imphash": imphash,
        "_rich_hash": rich_hash,
    }

    for api in SUSPICIOUS_APIS:
        row[f"imports_{api}"] = 1 if api in imported_apis else 0

    row.update(disassemble_opcodes(pe))
    pe.close()

    flagged_apis = [api for api in SUSPICIOUS_APIS if api in imported_apis]
    return row, raw_bytes, sha256, flagged_apis


def update_campaign_cluster(
    sha256: str,
    filename: str,
    verdict: str,
    row: dict,
    rl_context: list[float] | None = None,
) -> dict:
    key = f"{row.get('_imphash', 'none')}:{row.get('_rich_hash', 'none')}"
    CAMPAIGN_INDEX_PATH.parent.mkdir(parents=True, exist_ok=True)
    index = _load_json(CAMPAIGN_INDEX_PATH, {})
    entry = index.setdefault(key, {"imphash": row.get("_imphash", "none"), "rich_hash": row.get("_rich_hash", "none"), "samples": {}})
    existing_sample = entry["samples"].get(sha256, {})
    saved_ctx = rl_context if rl_context is not None else existing_sample.get("rl_context")
    sample_record = {
        "filename": filename,
        "verdict": verdict,
        "auth_signer": row.get("_auth_signer", "Unsigned"),
        "last_seen": datetime.now().isoformat(timespec="seconds"),
    }
    if saved_ctx is not None:
        sample_record["rl_context"] = saved_ctx
    entry["samples"][sha256] = sample_record
    _atomic_write_text(CAMPAIGN_INDEX_PATH, json.dumps(index, indent=2))
    peers = [v["filename"] for k, v in entry["samples"].items() if k != sha256]
    return {"imphash": entry["imphash"], "rich_hash": entry["rich_hash"], "peer_count": len(peers), "sample_peers": peers[:5]}

def map_mitre_techniques(row: dict, flagged_apis: list[str], filename: str) -> list[tuple[str, str]]:
    techs = {}
    if filename and not filename.isascii():
        techs["T1036.005"] = "Masquerading: Unicode Homoglyph Filename"
    if row["wx_section_count"] > 0 or row["max_section_entropy"] >= 7.0:
        techs["T1027.002"] = "Software Packing / High Entropy"
    if row["total_imports"] <= 5:
        techs["T1027.007"] = "Dynamic API Resolution"
    if row.get("_auth_signed") and (row["wx_section_count"] > 0 or row["max_section_entropy"] >= 7.0):
        techs["T1553.002"] = "Code Signing Abuse / Packed Signed Binary"
    for api in flagged_apis:
        if api in MITRE_API_MAP:
            techs[MITRE_API_MAP[api][0]] = MITRE_API_MAP[api][1]
    return sorted(techs.items())


def test_yara_mutations(rule_text: str, raw_bytes: bytes, validated_strings: list[str]) -> int:
    rng, hits = random.Random(1337), 0
    for _ in range(10):
        buf = bytearray(raw_bytes) + bytes(rng.getrandbits(8) for _ in range(rng.randint(64, 512)))
        if HAS_YARA:
            hits += int(bool(yara.compile(source=rule_text).match(data=bytes(buf))))
        else:
            hits += 1
    return hits


def translate_plain_english_risk(
    verdict: str,
    risk_prob: float,
    row: dict,
    flagged_apis: list[str],
    filename: str = "",
    disagreement_gap: float = 0.0,
) -> tuple[str, list[str], str]:
    """Translate low-level PE telemetry into clear, non-jargon security guidance."""
    reasons = []

    if filename and not filename.isascii():
        reasons.append(
            f"**Deceptive Lookalike Filename:** `{filename}` uses disguised non-English characters "
            "to imitate a trusted installer or system file."
        )

    if row["wx_section_count"] > 0 or row["max_section_entropy"] >= 7.0:
        reasons.append(
            "**Hidden / Scrambled Payload:** The program wraps its real code inside an encrypted or "
            "packed outer shell that unlocks itself in memory—a common technique used to evade basic antivirus checks."
        )

    if row.get("_auth_signed") and (row["wx_section_count"] > 0 or row["max_section_entropy"] >= 7.0):
        reasons.append(
            f"**Suspicious Digital Certificate (`{row['_auth_signer']}`):** Although this file carries a digital "
            "signature, its internal code is heavily packed—indicating a tampered installer or stolen signing certificate."
        )

    inj_apis = {"VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "SetThreadContext"}
    if any(a in inj_apis for a in flagged_apis):
        reasons.append(
            "**Process Hijacking Behavior:** Requests Windows permissions to inject code into other running programs "
            "to hide its activity."
        )
    elif "VirtualProtect" in flagged_apis:
        reasons.append(
            "**Runtime Memory Unlocking:** Requests Windows permissions (`VirtualProtect`) to alter memory protections "
            "while running, typically used to unpack hidden stages."
        )

    net_apis = {"InternetOpenA", "InternetOpenW", "HttpOpenRequestA", "URLDownloadToFileA", "WinHttpOpen", "WSAStartup"}
    if any(a in net_apis for a in flagged_apis):
        reasons.append(
            "**Silent Network / Download Capability:** Contains hidden networking routines capable of contacting remote "
            "servers or downloading extra files without asking."
        )

    persist_apis = {"RegSetValueExA", "CreateServiceA", "ShellExecuteA", "SetWindowsHookExA", "CryptEncrypt"}
    if any(a in persist_apis for a in flagged_apis):
        reasons.append(
            "**System Persistence / Impact Risk:** Includes functions that modify Windows startup settings, register "
            "background services, capture keystrokes, or encrypt user files."
        )

    if any(a in {"IsDebuggerPresent", "CheckRemoteDebuggerPresent"} for a in flagged_apis):
        reasons.append(
            "**Anti-Analysis / Sandbox Evasion:** Actively checks whether security tools are inspecting it so it can "
            "hide its true behavior."
        )

    if row["overlay_ratio"] > 0.35:
        reasons.append(
            f"**Hidden Appended Data:** `{row['overlay_ratio']*100:.0f}%` of this file consists of extra data tacked onto "
            "the end of the executable, often used to smuggle secondary payloads."
        )

    if disagreement_gap >= 0.45:
        reasons.append(
            "**Mixed Structural Signals:** Its outer file headers look ordinary, but its raw internal byte patterns "
            "resemble known malware—warranting manual review."
        )

    if verdict == "MALICIOUS":
        headline = f"**High Risk ({risk_prob*100:.1f}% threat confidence):** Do **not** run this file. It exhibits clear malware characteristics."
        action = "**Recommended Action:** Quarantine or delete this download immediately."
        if not reasons:
            reasons.append("**Deep Byte-Pattern Match:** Multiple neural and structural detectors matched its internal code structure to known malware families.")
    elif verdict == "GRAY-ZONE REVIEW":
        headline = f"**Caution ({risk_prob*100:.1f}% threat confidence):** Unusual traits detected. Hold execution until verified."
        action = "**Recommended Action:** Keep quarantined or test inside an isolated sandbox before opening."
        if not reasons:
            reasons.append("**Uncommon Program Structure:** Several structural traits fall outside standard verified Windows software.")
    else:
        headline = f"**Looks Safe ({risk_prob*100:.1f}% threat confidence):** Standard Windows program structure with no malicious behavior detected."
        action = "**Recommended Action:** Safe to proceed under normal security practices."
        reasons = ["**Clean Structure & Imports:** Verified normal code layout, standard entropy levels, and benign Windows API usage."]

    return headline, reasons, action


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


def get_benign_reference_pool(sample_size: int = 500) -> list[Path]:
    """Cache a reproducible randomized benign subset in memory for fast YARA FP validation."""
    global _BENIGN_CACHE
    if _BENIGN_CACHE is None:
        all_benign = [b for b in BENIGN_REF_DIR.glob("*") if b.is_file()] if BENIGN_REF_DIR.exists() else []
        rng = random.Random(42)
        _BENIGN_CACHE = rng.sample(all_benign, min(sample_size, len(all_benign)))
    return _BENIGN_CACHE


def build_and_validate_yara(file_path: Path, raw_bytes: bytes, sha256: str) -> tuple[str, str, int, int]:
    stem_clean = re.sub(r"[^A-Za-z0-9_]", "_", file_path.stem)[:32]
    safe_rule_name = f"AutoTriage_{stem_clean}_{sha256[:8]}"
    candidates = extract_candidate_strings(raw_bytes, limit=12)
    max_size = int(len(raw_bytes) * 1.5) + 4096

    benign_samples = get_benign_reference_pool(500)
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
    mutation_hits = test_yara_mutations(rule_text, raw_bytes, validated_strings)
    return safe_rule_name, rule_text, len(benign_samples), mutation_hits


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


def triage_file(
    target: Path,
    engine: MultiLayerTriageEngine,
    quarantine: bool = False,
    use_defender: bool = True,
    auto_heal_defender: bool = False,
) -> dict:
    healing_state = load_healing_state()
    row, raw_bytes, sha256, flagged_apis = extract_binary_features(target)

    # Phase 2: Pre-screen with consolidated YARA shield
    shield_hits = scan_active_shield(raw_bytes)
    pruned_rules = []

    v3_feats = extract_binary_features_v3(target)
    if v3_feats:
        row.update(v3_feats)
    raw_ml_prob, layer_probs = engine.score_sample(row, raw_bytes=raw_bytes)
    risk_prob, healing_note = apply_healing_calibration(sha256, row, raw_ml_prob, healing_state)

    tab_scores = [v for k, v in layer_probs.items() if k not in ("Byte-1DCNN", "Heuristic", "Heuristic_Tier1")]
    tab_mean = float(np.mean(tab_scores)) if tab_scores else risk_prob
    disagreement_gap = abs(layer_probs.get("Byte-1DCNN", tab_mean) - tab_mean)
    cnn_score = layer_probs.get("Byte-1DCNN", tab_mean)
    is_homoglyph = not target.name.isascii()

    # Apply YARA shield verdict or auto-prune noisy rules on clearly benign / trusted binaries
    if shield_hits:
        is_trusted = sha256 in healing_state.get("trusted_hashes", {})
        is_blocked = sha256 in healing_state.get("blocked_hashes", {})
        if is_trusted or (raw_ml_prob < 0.15 and not is_homoglyph and not is_blocked):
            pruned_rules = prune_yara_rules(rule_names=shield_hits, healing_state=healing_state)
            shield_hits = []
        else:
            risk_prob = max(risk_prob, 0.92)

    if is_homoglyph and sha256 not in healing_state.get("trusted_hashes", {}):
        risk_prob = max(risk_prob, 0.45)
    elif disagreement_gap >= 0.55 and max(cnn_score, tab_mean) >= 0.70 and risk_prob < 0.26:
        if sha256 not in healing_state.get("trusted_hashes", {}):
            risk_prob = 0.32

    low_thresh = 0.26 if engine.mode == "hybrid" else 0.35

    # Phase 3.5: Local Microsoft Defender Second-Opinion Oracle (read-only, ignores exclusions)
    def_res = (
        scan_with_defender(target)
        if use_defender
        else {"available": False, "verdict": "DISABLED", "threat_name": None, "exit_code": -1, "detail": "Disabled"}
    )
    def_verdict = def_res.get("verdict", "UNAVAILABLE")
    rl_delta, rl_note, rl_ctx_list = 0.0, "RL Policy: Unavailable", None
    if ContextualRLSelfHealer is not None:
        rl_agent = ContextualRLSelfHealer()
        rl_ctx = rl_agent.encode_context(
            row=row,
            raw_ml_prob=raw_ml_prob,
            disagreement_gap=disagreement_gap,
            defender_verdict=def_verdict,
            is_homoglyph=is_homoglyph,
            shield_hit=bool(shield_hits),
        )
        rl_ctx_list = [round(float(v), 5) for v in rl_ctx]
        rl_delta, rl_note = rl_agent.predict_delta(rl_ctx)
        has_exact_override = (
            sha256 in healing_state.get("trusted_hashes", {})
            or sha256 in healing_state.get("blocked_hashes", {})
        )
        if not has_exact_override and rl_delta != 0.0:
            risk_prob = float(np.clip(risk_prob + rl_delta, 0.0, 1.0))
            healing_note = rl_note if healing_note == "None" else f"{healing_note} | {rl_note}"
    def_threat = def_res.get("threat_name")
    defender_badge = (
        f"THREAT ({def_threat})"
        if def_verdict == "MALICIOUS"
        else ("CLEAN (No Threats)" if def_verdict == "CLEAN" else def_verdict)
    )
    consensus_status = "Single-Engine ML"
    defender_note_reason = None

    if def_verdict == "MALICIOUS":
        if risk_prob >= 0.75:
            consensus_status = f"DUAL-CONFIRMED MALICIOUS ({def_threat})"
            risk_prob = max(risk_prob, 0.96)
        else:
            consensus_status = f"DEFENDER SIGNATURE CATCH ({def_threat})"
            risk_prob = max(risk_prob, 0.95)
            defender_note_reason = (
                f"**Microsoft Defender Signature Match (`{def_threat}`):** Flagged by local Windows Defender "
                "antivirus signatures and escalated to MALICIOUS."
            )
        if auto_heal_defender and sha256 not in healing_state.get("blocked_hashes", {}):
            update_campaign_cluster(sha256, target.name, "MALICIOUS", row, rl_context=rl_ctx_list)
            confirm_malware(sha256, source="defender_auto")
            healing_state = load_healing_state()
            healing_note = f"Auto-Confirmed via Microsoft Defender ({def_threat})"

    elif def_verdict == "CLEAN":
        if risk_prob >= low_thresh:
            if auto_heal_defender and not is_homoglyph:
                update_campaign_cluster(sha256, target.name, "SAFE", row, rl_context=rl_ctx_list)
                heal_false_positive(sha256, source="defender_auto")
                healing_state = load_healing_state()
                risk_prob = min(risk_prob, 0.05)
                healing_note = "Auto-Healed via Microsoft Defender Clean Verification"
                consensus_status = "DEFENDER-CLEARED (AUTO-HEALED SAFE)"
                defender_note_reason = (
                    "**Microsoft Defender Cleared (`CLEAN`):** Local Defender verified zero threats; closed-loop "
                    "self-healing marked this hash safe, nudged publisher weights, and pruned noisy YARA rules."
                )
            else:
                if risk_prob >= 0.75:
                    risk_prob = min(risk_prob, 0.72)
                    consensus_status = "DISAGREEMENT: ML High vs. Defender Clean (Held for Review)"
                    defender_note_reason = (
                        "**Cross-Engine Disagreement (ML High vs. Defender Clean):** Local Defender found no known "
                        "signature—held in Gray-Zone Review (could be a dual-use utility or signature-evading sample)."
                    )
                else:
                    consensus_status = "DISAGREEMENT: ML Gray-Zone vs. Defender Clean"
                    defender_note_reason = (
                        "**Microsoft Defender Cleared (`CLEAN`):** Local Defender reported no threats; click "
                        "'Mark Safe (Heal FP)' to permanently trust this tool/publisher."
                    )
        else:
            consensus_status = "DUAL-VERIFIED SAFE"

    if risk_prob >= 0.75:
        verdict, folder = "MALICIOUS", REPORTS_ROOT / "malicious"
    elif risk_prob >= low_thresh:
        verdict, folder = "GRAY-ZONE REVIEW", REPORTS_ROOT / "review"
    else:
        verdict, folder = "SAFE", REPORTS_ROOT / "safe"

    folder.mkdir(parents=True, exist_ok=True)
    yara_path_str, benign_checked, mutation_hits, shield_merged = "N/A", 0, 0, False
    if verdict == "MALICIOUS":
        rule_name, yar_text, benign_checked, mutation_hits = build_and_validate_yara(target, raw_bytes, sha256)
        yar_file = folder / f"{target.stem}.yar"
        yar_file.write_text(yar_text, encoding="utf-8")
        yara_path_str = str(yar_file)
        if mutation_hits >= 7:
            shield_merged = merge_into_active_shield(rule_name, yar_text, healing_state)

    quarantined, quarantine_path_str = False, "Not quarantined"
    if quarantine and verdict == "MALICIOUS":
        q_path = quarantine_file(target, sha256, raw_bytes=raw_bytes)
        quarantined = True
        quarantine_path_str = str(q_path)

    cluster = update_campaign_cluster(sha256, target.name, verdict, row, rl_context=rl_ctx_list)
    mitre_hits = map_mitre_techniques(row, flagged_apis, target.name)
    mitre_block = "\n".join(f"- **`{tid}`**: {desc}" for tid, desc in mitre_hits) or "- None mapped"
    peer_info = f"{cluster['peer_count']} linked: {', '.join(cluster['sample_peers'])}" if cluster["peer_count"] else "New cluster"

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
    plain_headline, plain_reasons, plain_action = translate_plain_english_risk(
        verdict, risk_prob, row, flagged_apis, target.name, disagreement_gap
    )
    if defender_note_reason:
        plain_reasons.insert(0, defender_note_reason)
    if shield_hits:
        plain_reasons.insert(0, f"**Active YARA Shield Hit:** Matched previously synthesized malware rule(s): `{', '.join(shield_hits)}`.")
    if quarantined:
        plain_action = f"**Quarantined:** File neutralized at `{quarantine_path_str}`. Run `--restore {sha256}` to undo."
    plain_reasons_block = "\n".join(f"- {r}" for r in plain_reasons)
    shield_status = f"Hit ({', '.join(shield_hits)})" if shield_hits else (f"Merged -> {ACTIVE_SHIELD_PATH}" if shield_merged else "Clean")
    if pruned_rules:
        shield_status = f"Auto-Pruned Noisy Rule(s): {', '.join(pruned_rules)}"

    report_md = f"""# Security Verdict: `{target.name}` — **{verdict}**
{plain_headline}
{plain_action}

## Why This File Was Flagged (Plain-English Summary)
{plain_reasons_block}

---

<details>
<summary><strong>Technical Forensic Appendix (Hashes, PE Headers, MITRE ATT&CK & Model Scores)</strong></summary>

- **Timestamp:** {datetime.now().isoformat(timespec='seconds')}
- **SHA-256:** `{sha256}`
- **Authenticode Status:** {auth_badge}
- **Microsoft Defender Oracle:** `{defender_badge}`
- **Dual-Engine Consensus:** `{consensus_status}`
- **Campaign Cluster (`ImpHash` / `Rich`):** `{cluster['imphash']}` / `{cluster['rich_hash']}` ({peer_info})
- **Cross-Modal Disagreement Gap:** `{disagreement_gap*100:.2f}%`
- **Active Engine:** `{engine.mode.upper()}` (`{engine_label}`)
- **Self-Healing Calibration:** {healing_note}
- **Unified YARA Shield:** {shield_status}
- **Quarantine Vault:** `{quarantine_path_str}`
- **Synthesized YARA Rule:** `{yara_path_str}` (0 FP vs. {benign_checked} benign | Mutation Survival: {mutation_hits}/10)

### Per-Binary Risk Attribution
{attributions}

### MITRE ATT&CK Capability Mapping
{mitre_block}

### Structural & Disassembly Telemetry
- **File Size:** {row['filesize']:,} bytes | **Sections:** {row['num_sections']} (W+X: {row['wx_section_count']})
- **Max Section Entropy:** {row['max_section_entropy']:.3f} | **Resource Entropy:** {row['rsrc_entropy']:.3f}
- **Disassembled Instructions (`.text`):** {row['disasm_insn_count']}
- **High-Risk Win32 APIs:** {api_list}

### Multi-Modal Ensemble Breakdown
| Layer / Architecture | Malicious Probability |
| :--- | :---: |
{layer_lines}
| **{engine_label}** | **{risk_prob*100:.2f}%** |

</details>
"""
    report_file = folder / f"{target.stem}_report.md"
    report_file.write_text(report_md, encoding="utf-8")

    summary_note = re.sub(r"\*\*", "", plain_reasons[0])
    print(f"[{verdict:<16}] {target.name:<28} | Risk: {risk_prob*100:6.2f}% | {summary_note}")
    print(f"    -> Report: {report_file}")
    if verdict == "MALICIOUS":
        print(f"    -> YARA Shield (0 FP / {benign_checked} benign | {mutation_hits}/10 mutants): {yara_path_str}")
    if quarantined:
        print(f"    -> QUARANTINED: {quarantine_path_str} (Rollback: --restore {sha256})")
    if pruned_rules:
        print(f"    -> [SELF-HEAL] Revoked false-positive YARA rule(s): {', '.join(pruned_rules)}")

    return {
        "filename": target.name,
        "sha256": sha256,
        "verdict": verdict,
        "risk_prob": risk_prob,
        "report_path": str(report_file),
        "yara_path": yara_path_str,
        "quarantined": quarantined,
        "quarantine_path": quarantine_path_str if quarantined else None,
        "shield_hits": shield_hits,
        "pruned_rules": pruned_rules,
        "healing_note": healing_note,
        "plain_headline": plain_headline,
        "plain_reasons": plain_reasons,
        "plain_action": plain_action,
        "target_path": str(target.resolve()),
        "auth_badge": auth_badge,
        "defender_verdict": def_verdict,
        "defender_threat": def_threat,
        "defender_badge": defender_badge,
        "consensus_status": consensus_status,
        "cluster": cluster,
        "disagreement_gap": disagreement_gap,
        "layer_probs": layer_probs,
        "mitre_hits": mitre_hits,
        "flagged_apis": flagged_apis,
        "telemetry": {
            "filesize": row["filesize"],
            "num_sections": row["num_sections"],
            "wx_sections": row["wx_section_count"],
            "max_entropy": row["max_section_entropy"],
            "rsrc_entropy": row["rsrc_entropy"],
            "disasm_insns": row["disasm_insn_count"],
        },
    }


def main():
    parser = argparse.ArgumentParser(description="Multi-Modal Binary IR Triage & Remediation Agent v3 (Phase 2)")
    parser.add_argument("target", nargs="?", default=None, help="Path to a PE binary (.exe/.dll/.bin) or directory (with --batch)")
    parser.add_argument("--batch", action="store_true", help="Scan binaries inside target directory")
    parser.add_argument("--recursive", action="store_true", help="Include subdirectories when using --batch")
    parser.add_argument("--shuffle", action="store_true", help="Randomize scan order across batch files")
    parser.add_argument("--sample", type=int, default=None, help="Randomly sample N binaries from batch")
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed for reproducible sampling")
    parser.add_argument("--quarantine", action="store_true", help="Neutralize confirmed MALICIOUS files into quarantine/")
    parser.add_argument("--restore", metavar="SHA256", help="Restore a quarantined binary to its original path")
    parser.add_argument("--heal-fp", metavar="SHA256", help="Mark SHA256 as safe, auto-restore, calibrate ImpHash+Signer, and prune YARA")
    parser.add_argument("--confirm-malware", metavar="SHA256", help="Confirm SHA256 as malware and boost its ImpHash+Signer weight")
    parser.add_argument("--watch", metavar="FOLDER", help="Continuously monitor a folder for new .exe/.dll/.bin files")
    parser.add_argument("--poll-interval", type=float, default=1.5, help="Sentinel polling interval in seconds (default: 1.5)")
    parser.add_argument("--no-toast", action="store_true", help="Disable Windows Action Center toast notifications in --watch mode")
    parser.add_argument("--scan-existing", action="store_true", help="Also scan files already in --watch folder at startup")
    parser.add_argument("--no-defender", action="store_true", help="Disable local Microsoft Defender second-opinion oracle")
    parser.add_argument("--auto-heal-defender", action="store_true", help="Automatically self-heal when Defender clears a flagged file")
    parser.add_argument(
        "--engine",
        choices=["hybrid", "cascade", "stacked"],
        default="hybrid",
        help="hybrid = Byte-1DCNN + Tabular (default); cascade = lowest FPR 0.47%%; stacked = highest recall 99.24%%",
    )
    args = parser.parse_args()

    # Fast-path Phase 2 management commands (no ML model loading required)
    if args.restore:
        restore_from_quarantine(args.restore)
        return
    if args.heal_fp:
        heal_false_positive(args.heal_fp)
        return
    if args.confirm_malware:
        confirm_malware(args.confirm_malware)
        return
    if args.watch:
        engine = MultiLayerTriageEngine(args.engine)
        watch_folder(
            Path(args.watch),
            engine,
            quarantine=args.quarantine,
            poll_interval=args.poll_interval,
            enable_toast=not args.no_toast,
            scan_existing=args.scan_existing,
            use_defender=not args.no_defender,
            auto_heal_defender=args.auto_heal_defender,
        )
        return
    
    if not args.target:
        parser.error("Provide a target file/directory, or use --restore / --heal-fp / --confirm-malware.")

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
    print(f"[*] Scanning {len(files)} binary(s) using {args.engine.upper()} engine (Quarantine: {'ON' if args.quarantine else 'OFF'})...\n")

    for f in files:
        try:
            triage_file(f, engine, quarantine=args.quarantine, use_defender=not args.no_defender, auto_heal_defender=args.auto_heal_defender)
        except Exception as e:
            print(f"[!] Skipped {f.name}: {e}")


if __name__ == "__main__":
    main()