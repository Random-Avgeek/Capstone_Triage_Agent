import os
import re
import json
import math
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed

import pefile
import pandas as pd
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

# =============================================================================
# 1. Feature Schema Constants (78 Legacy v2 + 200 New v3 = 278 Numeric Features)
# =============================================================================

SUSPICIOUS_APIS_V2 = [
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory",
    "ReadProcessMemory", "CreateRemoteThread", "OpenProcess", "NtUnmapViewOfSection",
    "SetThreadContext", "ResumeThread", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "GetTickCount", "Sleep", "InternetOpenA", "InternetOpenW", "HttpOpenRequestA",
    "URLDownloadToFileA", "WinHttpOpen", "WSAStartup", "RegSetValueExA",
    "CreateServiceA", "ShellExecuteA", "SetWindowsHookExA", "CryptEncrypt",
]

SUSPICIOUS_APIS_V3 = [
    "NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtProtectVirtualMemory",
    "NtCreateThreadEx", "NtMapViewOfSection", "NtQueueApcThread",
    "NtQueryInformationProcess", "NtSetInformationThread", "NtQuerySystemInformation",
    "NtClose", "RtlMoveMemory", "RtlCopyMemory", "VirtualFree", "VirtualQuery",
    "VirtualQueryEx", "HeapCreate", "HeapAlloc", "GlobalAlloc", "LocalAlloc",
    "QueueUserAPC", "CreateRemoteThreadEx", "SuspendThread", "GetThreadContext",
    "OpenThread", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "LdrLoadDll", "CreateProcessA", "CreateProcessW",
    "CreateProcessInternalW", "WinExec", "ShellExecuteW", "ShellExecuteExW",
    "CreateToolhelp32Snapshot", "Process32First", "Process32Next", "Module32First",
    "EnumProcesses", "TerminateProcess", "AdjustTokenPrivileges",
    "LookupPrivilegeValueA", "LookupPrivilegeValueW", "OpenProcessToken",
    "ImpersonateLoggedOnUser", "GetAsyncKeyState", "GetKeyState",
    "GetForegroundWindow", "GetDC", "BitBlt", "SetClipboardData", "GetClipboardData",
    "RegOpenKeyExA", "RegOpenKeyExW", "RegSetValueExW", "RegCreateKeyExA",
    "RegCreateKeyExW", "CreateServiceW", "StartServiceA", "StartServiceW",
    "CryptAcquireContextA", "CryptAcquireContextW", "CryptDecrypt", "CryptGenKey",
    "CryptImportKey", "BCryptEncrypt", "BCryptDecrypt", "InternetReadFile",
    "InternetConnectA", "InternetConnectW", "HttpSendRequestA",
    "URLDownloadToFileW", "WSASocketA",
]

ALL_TRACKED_APIS = SUSPICIOUS_APIS_V2 + SUSPICIOUS_APIS_V3  # 100 APIs

API_CLUSTERS = {
    "injection": {
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory",
        "ReadProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "OpenProcess", "NtUnmapViewOfSection", "SetThreadContext", "ResumeThread",
        "NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtProtectVirtualMemory",
        "NtCreateThreadEx", "NtMapViewOfSection", "NtQueueApcThread",
        "QueueUserAPC", "RtlMoveMemory", "RtlCopyMemory",
    },
    "evasion": {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "GetTickCount", "Sleep",
        "NtQueryInformationProcess", "NtSetInformationThread",
        "NtQuerySystemInformation", "LoadLibraryA", "LoadLibraryW",
        "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "LdrLoadDll",
    },
    "network": {
        "InternetOpenA", "InternetOpenW", "HttpOpenRequestA", "URLDownloadToFileA",
        "URLDownloadToFileW", "WinHttpOpen", "WSAStartup", "InternetReadFile",
        "InternetConnectA", "InternetConnectW", "HttpSendRequestA", "WSASocketA",
    },
    "persistence": {
        "RegSetValueExA", "RegSetValueExW", "RegOpenKeyExA", "RegOpenKeyExW",
        "RegCreateKeyExA", "RegCreateKeyExW", "CreateServiceA", "CreateServiceW",
        "StartServiceA", "StartServiceW", "ShellExecuteA", "ShellExecuteW",
        "ShellExecuteExW", "SetWindowsHookExA", "CreateProcessA", "CreateProcessW",
        "CreateProcessInternalW", "WinExec", "AdjustTokenPrivileges",
        "LookupPrivilegeValueA", "LookupPrivilegeValueW", "OpenProcessToken",
        "ImpersonateLoggedOnUser",
    },
    "crypto": {
        "CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA",
        "CryptAcquireContextW", "CryptGenKey", "CryptImportKey",
        "BCryptEncrypt", "BCryptDecrypt",
    },
    "discovery": {
        "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
        "Module32First", "EnumProcesses", "GetAsyncKeyState", "GetKeyState",
        "GetForegroundWindow", "GetDC", "BitBlt", "GetClipboardData",
    },
}

TRACKED_OPCODES_V2 = [
    "mov", "push", "pop", "call", "jmp", "je", "jne", "jz", "jnz",
    "cmp", "test", "xor", "add", "sub", "lea", "ret", "nop", "inc",
    "dec", "and", "or", "shl", "shr", "int", "syscall",
]

TRACKED_OPCODES_V3 = [
    "ror", "rol", "not", "neg", "imul", "div", "idiv",
    "rep", "stosb", "movsb", "scasb", "cpuid", "rdtsc", "xchg", "bswap",
]

ALL_TRACKED_OPCODES = TRACKED_OPCODES_V2 + TRACKED_OPCODES_V3  # 40 Opcodes

OPCODE_BIGRAMS = [
    ("push", "call"), ("push", "push"), ("mov", "call"), ("lea", "push"),
    ("xor", "jnz"), ("xor", "jz"), ("test", "jz"), ("test", "jnz"),
    ("cmp", "je"), ("cmp", "jne"), ("call", "pop"), ("call", "test"),
    ("call", "cmp"), ("mov", "mov"), ("sub", "mov"), ("add", "jmp"),
    ("pop", "ret"), ("leave", "ret"), ("nop", "nop"), ("xor", "mov"),
]

STANDARD_SECTIONS = {
    ".text", ".rdata", ".data", ".rsrc", ".reloc", ".idata",
    ".pdata", ".bss", ".tls", ".edata", ".debug", ".gfids", ".00cfg",
}

TRUSTED_VENDORS = (
    b"microsoft", b"windows", b"digicert", b"verisign",
    b"globalsign", b"sectigo", b"nvidia", b"intel", b"amd", b"google",
)

PACKER_KEYWORDS = (
    "upx", "themida", "vmprotect", "aspack", "mpress", "pecompact",
    "fsg", "petite", "nspack", "obsidium", "armadillo", "enigma", "packer", "crypt",
)

# Pre-compiled regexes for C-speed string & IOC extraction
RE_ASCII_STR = re.compile(rb"[\x20-\x7e]{6,}")
RE_UTF16_STR = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
RE_ZERO_RUN = re.compile(rb"\x00+")
RE_NONZERO_RUN = re.compile(rb"[^\x00]+")
RE_URL = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]{6,}", re.I)
RE_IPV4 = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
RE_REG = re.compile(rb"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM\\|HKCU\\|CurrentVersion\\Run)", re.I)
RE_PS = re.compile(rb"(?:powershell(?:\.exe)?|FromBase64String|-EncodedCommand|-enc\s)", re.I)
RE_CMD = re.compile(rb"(?:cmd\.exe\s*/c|wscript\.exe|cscript\.exe|mshta\.exe|rundll32\.exe|regsvr32\.exe)", re.I)
RE_B64 = re.compile(rb"[A-Za-z0-9+/]{64,}={0,2}")
RE_PDB = re.compile(rb"[A-Za-z]:\\[^\x00\r\n]{4,}\.pdb", re.I)
RE_EMBED_PE = re.compile(rb"(?:This program cannot be run in DOS mode|MZ\x90\x00)", re.I)
RE_CRYPTO_STR = re.compile(rb"(?:AES|Rijndael|ChaCha20|RSA|SHA256|BEGIN PUBLIC KEY|BEGIN RSA)", re.I)


# =============================================================================
# 2. SIG.txt Packer / Compiler Signature Loader (PE-bear / PEiD Compatible)
# =============================================================================

def _load_sig_database() -> list[tuple[str, bool, re.Pattern]]:
    """Load PEiD-style byte signatures from SIG.txt if available, plus core fallbacks."""
    compiled_sigs: list[tuple[str, bool, re.Pattern]] = []
    sig_candidates = [
        Path("SIG.txt"),
        Path("models/SIG.txt"),
        Path("data/SIG.txt"),
    ]
    sig_path = next((p for p in sig_candidates if p.exists()), None)

    if sig_path:
        cur_name = ""
        cur_sig = ""
        ep_only = True
        try:
            for raw_line in sig_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.strip()
                if not line or line.startswith(";"):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    if cur_name and cur_sig:
                        pat = _peid_hex_to_regex(cur_sig)
                        if pat is not None:
                            compiled_sigs.append((cur_name.lower(), ep_only, pat))
                    cur_name = line[1:-1].strip()
                    cur_sig = ""
                    ep_only = True
                elif line.lower().startswith("signature"):
                    _, val = line.split("=", 1)
                    cur_sig = val.strip()
                elif line.lower().startswith("ep_only"):
                    _, val = line.split("=", 1)
                    ep_only = val.strip().lower() == "true"
            if cur_name and cur_sig:
                pat = _peid_hex_to_regex(cur_sig)
                if pat is not None:
                    compiled_sigs.append((cur_name.lower(), ep_only, pat))
        except Exception:
            pass

    # Built-in fallback signatures when SIG.txt is absent or sparse
    if not compiled_sigs:
        builtin = [
            ("upx packer", True, "60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57"),
            ("upx64 packer", True, "53 56 57 55 48 8D 35 ?? ?? ?? ?? 48 8D BE"),
            ("aspack packer", True, "60 E8 03 00 00 00 E9 EB 04 5D 45 55 C3 E8 01"),
            ("mpress packer", True, "60 E8 00 00 00 00 58 05 ?? ?? ?? ?? 8B 30"),
            ("msvc compiler", True, "55 8B EC 6A FF 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 64 A1 00 00 00 00"),
            ("msvc64 compiler", True, "48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 E9"),
            ("mingw gcc compiler", True, "55 89 E5 83 EC ?? C7 04 24 01 00 00 00"),
            ("delphi compiler", True, "55 8B EC 83 C4 ?? B8 ?? ?? ?? ?? E8"),
        ]
        for name, ep_flag, hex_str in builtin:
            pat = _peid_hex_to_regex(hex_str)
            if pat is not None:
                compiled_sigs.append((name, ep_flag, pat))

    return compiled_sigs


def _peid_hex_to_regex(hex_pattern: str) -> re.Pattern | None:
    tokens = hex_pattern.split()
    if len(tokens) < 4 or len(tokens) > 96:
        return None
    parts = []
    for tok in tokens:
        if tok in ("??", "?"):
            parts.append(b".")
        elif len(tok) == 2:
            try:
                val = int(tok, 16)
                parts.append(re.escape(bytes([val])))
            except ValueError:
                return None
        else:
            return None
    try:
        return re.compile(b"".join(parts), re.DOTALL)
    except re.error:
        return None


SIG_DATABASE = _load_sig_database()


# =============================================================================
# 3. Domain-Specific Feature Extractors
# =============================================================================

def calc_entropy(data: bytes) -> float:
    length = len(data)
    if length == 0:
        return 0.0
    ent = 0.0
    inv_len = 1.0 / length
    for byte_val in range(256):
        cnt = data.count(byte_val)
        if cnt > 0:
            p = cnt * inv_len
            ent -= p * math.log2(p)
    return ent


def inspect_authenticode_and_sigs(pe: pefile.PE, raw_bytes: bytes) -> dict:
    has_auth, auth_size, vendor_hint = 0, 0, 0
    try:
        sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > sec_idx:
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx]
            offset, size = sec_dir.VirtualAddress, sec_dir.Size
            if offset > 0 and size > 8 and (offset + size) <= len(raw_bytes):
                has_auth = 1
                auth_size = int(size)
                pkcs7_low = raw_bytes[offset + 8 : offset + size].lower()
                if any(
                    (v in pkcs7_low) or (v.decode("ascii").encode("utf-16le") in pkcs7_low)
                    for v in TRUSTED_VENDORS
                ):
                    vendor_hint = 1
    except Exception:
        pass

    # Entry-point & header signature matching (PE-bear / SIG.txt)
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_offset = pe.get_offset_from_rva(ep_rva) if ep_rva else None
    ep_window = raw_bytes[ep_offset : ep_offset + 256] if (ep_offset and 0 <= ep_offset < len(raw_bytes)) else b""
    head_window = raw_bytes[:4096]

    sig_matches, packer_flag, compiler_flag = 0, 0, 0
    for sig_name, ep_only, regex_pat in SIG_DATABASE:
        target_buf = ep_window if ep_only else head_window
        if target_buf and regex_pat.search(target_buf):
            sig_matches += 1
            if any(pk in sig_name for pk in PACKER_KEYWORDS):
                packer_flag = 1
            else:
                compiler_flag = 1

    data_dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    def _has_dir(dir_name: str) -> int:
        idx = pefile.DIRECTORY_ENTRY.get(dir_name, -1)
        if 0 <= idx < len(data_dirs):
            return 1 if (data_dirs[idx].VirtualAddress > 0 and data_dirs[idx].Size > 0) else 0
        return 0

    rich_obj = getattr(pe, "RICH_HEADER", None)
    has_rich = 1 if rich_obj else 0
    rich_entries = (len(rich_obj.values) // 2) if (rich_obj and getattr(rich_obj, "values", None)) else 0
    rich_xor = int(getattr(rich_obj, "checksum", 0) or 0) if rich_obj else 0

    chars = pe.FILE_HEADER.Characteristics
    is_dll = 1 if (chars & 0x2000) else 0
    is_stripped_relocs = 1 if (chars & 0x0001) else 0

    return {
        "has_authenticode": has_auth,
        "authenticode_size": auth_size,
        "authenticode_ratio": (auth_size / len(raw_bytes)) if raw_bytes else 0.0,
        "is_trusted_vendor_hint": vendor_hint,
        "has_rich_header": has_rich,
        "rich_header_entries": rich_entries,
        "rich_xor_key": rich_xor,
        "has_tls_callbacks": _has_dir("IMAGE_DIRECTORY_ENTRY_TLS"),
        "has_debug_dir": _has_dir("IMAGE_DIRECTORY_ENTRY_DEBUG"),
        "has_delay_import": _has_dir("IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"),
        "has_bound_import": _has_dir("IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT"),
        "has_reloc_dir": _has_dir("IMAGE_DIRECTORY_ENTRY_BASERELOC"),
        "checksum_is_zero": 1 if pe.OPTIONAL_HEADER.CheckSum == 0 else 0,
        "is_64bit": 1 if pe.FILE_HEADER.Machine == 0x8664 else 0,
        "sig_txt_match_count": sig_matches,
        "sig_txt_packer_flag": packer_flag,
        "sig_txt_compiler_flag": compiler_flag,
        "has_load_config": _has_dir("IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"),
        "is_dll": is_dll,
        "is_stripped_relocs": is_stripped_relocs,
    }


def disassemble_and_cfg(pe: pefile.PE) -> dict:
    """Single-pass Capstone disassembler extracting 40 opcodes, 20 bigrams & 10 CFG metrics."""
    out = {f"op_{op}": 0.0 for op in ALL_TRACKED_OPCODES}
    out["disasm_insn_count"] = 0
    for a, b in OPCODE_BIGRAMS:
        out[f"bigram_{a}_{b}"] = 0.0
    cfg_keys = [
        "cfg_basic_blocks", "cfg_mean_block_len", "cfg_max_block_len",
        "cfg_branch_density", "cfg_cond_jump_ratio", "cfg_uncond_jump_ratio",
        "cfg_back_edge_ratio", "cfg_indirect_call_ratio", "cfg_indirect_jump_ratio",
        "cfg_crypto_bitop_density",
    ]
    for ck in cfg_keys:
        out[ck] = 0.0

    code_bytes = b""
    for s in pe.sections:
        if s.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            code_bytes = s.get_data()[:16384]
            break
    if not code_bytes:
        return out

    mode = CS_MODE_64 if pe.FILE_HEADER.Machine == 0x8664 else CS_MODE_32
    md = Cs(CS_ARCH_X86, mode)

    cond_jumps = {"je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle", "js", "jns"}
    uncond_jumps = {"jmp"}
    terminators = cond_jumps | uncond_jumps | {"ret", "retn", "iret", "call"}

    total_insns = 0
    prev_mnem = None
    bigram_counts = {f"bigram_{a}_{b}": 0.0 for a, b in OPCODE_BIGRAMS}

    block_lens = []
    cur_block_len = 0
    cond_cnt, uncond_cnt, back_edges = 0, 0, 0
    total_calls, indirect_calls = 0, 0
    total_jumps, indirect_jumps = 0, 0

    for insn in md.disasm(code_bytes, 0x1000):
        mnem = insn.mnemonic.lower()
        op_str = insn.op_str.strip().lower()
        total_insns += 1
        cur_block_len += 1

        op_key = f"op_{mnem}"
        if op_key in out:
            out[op_key] += 1.0

        if prev_mnem is not None:
            bg_key = f"bigram_{prev_mnem}_{mnem}"
            if bg_key in bigram_counts:
                bigram_counts[bg_key] += 1.0
        prev_mnem = mnem

        if mnem == "call":
            total_calls += 1
            if op_str and not op_str.startswith("0x"):
                indirect_calls += 1
        elif mnem in cond_jumps or mnem in uncond_jumps:
            total_jumps += 1
            if mnem in cond_jumps:
                cond_cnt += 1
            else:
                uncond_cnt += 1
            if op_str.startswith("0x"):
                try:
                    target = int(op_str, 16)
                    if target < insn.address:
                        back_edges += 1
                except ValueError:
                    pass
            elif op_str:
                indirect_jumps += 1

        if mnem in terminators:
            block_lens.append(cur_block_len)
            cur_block_len = 0

    if cur_block_len > 0:
        block_lens.append(cur_block_len)

    if total_insns > 0:
        for op in ALL_TRACKED_OPCODES:
            out[f"op_{op}"] /= total_insns
        if total_insns > 1:
            denom = float(total_insns - 1)
            for bg_key, cnt in bigram_counts.items():
                out[bg_key] = cnt / denom

    out["disasm_insn_count"] = total_insns
    n_blocks = len(block_lens)
    out["cfg_basic_blocks"] = n_blocks
    out["cfg_mean_block_len"] = (sum(block_lens) / n_blocks) if n_blocks > 0 else 0.0
    out["cfg_max_block_len"] = max(block_lens) if block_lens else 0.0
    out["cfg_branch_density"] = (total_jumps / total_insns) if total_insns > 0 else 0.0
    out["cfg_cond_jump_ratio"] = (cond_cnt / total_jumps) if total_jumps > 0 else 0.0
    out["cfg_uncond_jump_ratio"] = (uncond_cnt / total_jumps) if total_jumps > 0 else 0.0
    out["cfg_back_edge_ratio"] = (back_edges / total_jumps) if total_jumps > 0 else 0.0
    out["cfg_indirect_call_ratio"] = (indirect_calls / total_calls) if total_calls > 0 else 0.0
    out["cfg_indirect_jump_ratio"] = (indirect_jumps / total_jumps) if total_jumps > 0 else 0.0
    out["cfg_crypto_bitop_density"] = sum(
        out[f"op_{c}"] for c in ("xor", "shl", "shr", "ror", "rol", "not", "bswap")
    )
    return out


def extract_byte_and_string_telemetry(
    raw_bytes: bytes,
    head_entropy: float,
    overlay_offset: int | None,
    size_of_headers: int,
) -> dict:
    filesize = len(raw_bytes)
    head = raw_bytes[:65536]
    n_head = len(head)

    # 4-quartile sliding file entropy
    if filesize >= 4:
        q_len = filesize // 4
        q_ents = [
            calc_entropy(raw_bytes[0:q_len]),
            calc_entropy(raw_bytes[q_len : 2 * q_len]),
            calc_entropy(raw_bytes[2 * q_len : 3 * q_len]),
            calc_entropy(raw_bytes[3 * q_len :]),
        ]
    else:
        q_ents = [head_entropy] * 4

    max_q_jump = max(abs(q_ents[i + 1] - q_ents[i]) for i in range(3))
    tail_ent = calc_entropy(raw_bytes[-16384:]) if filesize > 16384 else head_entropy
    overlay_ent = calc_entropy(raw_bytes[overlay_offset : overlay_offset + 32768]) if overlay_offset else 0.0

    # DOS stub & header slack forensics
    dos_stub_nonstd = 1 if (filesize >= 128 and b"This program cannot be run in DOS mode" not in raw_bytes[:256]) else 0
    slack_start = min(size_of_headers, filesize)
    header_slack_ent = calc_entropy(raw_bytes[max(0, slack_start - 256) : slack_start]) if slack_start > 64 else 0.0

    # Byte histogram & moments on first 64 KB
    if n_head > 0:
        hist = [head.count(i) for i in range(256)]
        inv_n = 1.0 / n_head
        null_ratio = hist[0] * inv_n
        ff_ratio = hist[255] * inv_n
        printable_ratio = sum(hist[0x20:0x7F]) * inv_n
        high_ratio = sum(hist[0x80:256]) * inv_n
        unique_bytes = sum(1 for c in hist if c > 0)
        byte_mean = sum(i * hist[i] for i in range(256)) * inv_n
        byte_var = sum(((i - byte_mean) ** 2) * hist[i] for i in range(256)) * inv_n
        byte_std = math.sqrt(byte_var)

        longest_zero = max((m.end() - m.start() for m in RE_ZERO_RUN.finditer(head)), default=0)
        longest_nonzero = max((m.end() - m.start() for m in RE_NONZERO_RUN.finditer(head)), default=0)

        sample_slice = head[:8192]
        if len(sample_slice) > 1:
            repeats = sum(1 for i in range(1, len(sample_slice)) if sample_slice[i] == sample_slice[i - 1])
            adj_repeat_ratio = repeats / (len(sample_slice) - 1)
        else:
            adj_repeat_ratio = 0.0
    else:
        null_ratio = ff_ratio = printable_ratio = high_ratio = 0.0
        unique_bytes = 0
        byte_mean = byte_std = 0.0
        longest_zero = longest_nonzero = 0
        adj_repeat_ratio = 0.0

    # String & IOC scan across first 128 KB
    scan_buf = raw_bytes[:131072]
    ascii_strs = RE_ASCII_STR.findall(scan_buf)
    utf16_strs = RE_UTF16_STR.findall(scan_buf)
    all_lens = [len(s) for s in ascii_strs] + [len(s) // 2 for s in utf16_strs]
    mean_str_len = (sum(all_lens) / len(all_lens)) if all_lens else 0.0
    max_str_len = max(all_lens, default=0)
    joined_sample = b"".join(ascii_strs[:120])[:8192]
    str_ent = calc_entropy(joined_sample) if joined_sample else 0.0

    has_url = 1 if RE_URL.search(scan_buf) else 0
    has_ip = 1 if RE_IPV4.search(scan_buf) else 0
    has_reg = 1 if RE_REG.search(scan_buf) else 0
    has_ps = 1 if RE_PS.search(scan_buf) else 0
    has_cmd = 1 if RE_CMD.search(scan_buf) else 0
    has_b64 = 1 if RE_B64.search(scan_buf) else 0
    has_pdb = 1 if RE_PDB.search(scan_buf) else 0
    has_embed_pe = 1 if RE_EMBED_PE.search(raw_bytes[512:131072]) else 0
    has_crypto_str = 1 if RE_CRYPTO_STR.search(scan_buf) else 0
    susp_str_hits = has_url + has_ip + has_reg + has_ps + has_cmd + has_b64 + has_embed_pe

    return {
        # 20 Byte & Entropy Telemetry Features
        "entropy_q1": q_ents[0],
        "entropy_q2": q_ents[1],
        "entropy_q3": q_ents[2],
        "entropy_q4": q_ents[3],
        "max_quartile_entropy_jump": max_q_jump,
        "tail_16k_entropy": tail_ent,
        "head_tail_entropy_diff": abs(head_entropy - tail_ent),
        "null_byte_ratio": null_ratio,
        "ff_byte_ratio": ff_ratio,
        "printable_ascii_ratio": printable_ratio,
        "high_byte_ratio": high_ratio,
        "byte_mean": byte_mean,
        "byte_std": byte_std,
        "unique_byte_count": unique_bytes,
        "longest_zero_run": longest_zero,
        "longest_nonzero_run": longest_nonzero,
        "adjacent_byte_repeat_ratio": adj_repeat_ratio,
        "dos_stub_nonstandard": dos_stub_nonstd,
        "header_slack_entropy": header_slack_ent,
        "overlay_entropy": overlay_ent,
        # 15 String & IOC Telemetry Features
        "ascii_string_count": len(ascii_strs),
        "utf16_string_count": len(utf16_strs),
        "mean_string_len": mean_str_len,
        "max_string_len": max_str_len,
        "string_entropy": str_ent,
        "has_url_string": has_url,
        "has_ipv4_string": has_ip,
        "has_registry_string": has_reg,
        "has_powershell_string": has_ps,
        "has_cmd_exec_string": has_cmd,
        "has_base64_blob": has_b64,
        "has_pdb_path": has_pdb,
        "has_embedded_pe_str": has_embed_pe,
        "has_crypto_const_str": has_crypto_str,
        "suspicious_string_hits": susp_str_hits,
    }


# =============================================================================
# 4. Unified 278-Feature Extraction Entry Point (Shared by Train & Inference)
# =============================================================================

def extract_binary_features_v3(file_path: Path) -> dict | None:
    """Extract all 278 static, structural, CFG, and byte-level features from a PE binary."""
    try:
        raw_bytes = file_path.read_bytes()
        pe = pefile.PE(data=raw_bytes, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
        ])
    except Exception:
        return None

    filesize = len(raw_bytes)
    head_entropy = calc_entropy(raw_bytes[:65536])
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    size_of_headers = pe.OPTIONAL_HEADER.SizeOfHeaders

    entropies, raw_sizes, virt_sizes = [], [], []
    virt_raw_diffs, virt_raw_ratios = [], []
    wx_sections, high_ent_sections = 0, 0
    writable_sections, exec_sections, readonly_sections = 0, 0, 0
    zero_raw_sections, nonstd_sections = 0, 0
    rsrc_entropy, rsrc_raw_bytes, code_raw_bytes = 0.0, 0, 0
    entry_in_exec, entry_sec_entropy, entry_sec_wx, entry_sec_idx, entry_offset_ratio = 0, 0.0, 0, -1, 0.0

    for idx, s in enumerate(pe.sections):
        ent = s.get_entropy()
        entropies.append(ent)
        raw_sizes.append(s.SizeOfRawData)
        virt_sizes.append(s.Misc_VirtualSize)
        virt_raw_diffs.append(max(0, s.Misc_VirtualSize - s.SizeOfRawData))
        if s.SizeOfRawData > 0:
            virt_raw_ratios.append(s.Misc_VirtualSize / s.SizeOfRawData)

        is_write = bool(s.Characteristics & 0x80000000)
        is_exec = bool(s.Characteristics & 0x20000000)
        is_read = bool(s.Characteristics & 0x40000000)
        if is_write:
            writable_sections += 1
        if is_exec:
            exec_sections += 1
            code_raw_bytes += s.SizeOfRawData
        if is_read and not is_write and not is_exec:
            readonly_sections += 1
        if is_write and is_exec:
            wx_sections += 1
        if ent >= 7.0:
            high_ent_sections += 1
        if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0:
            zero_raw_sections += 1

        sec_name = s.Name.rstrip(b"\x00").decode("ascii", errors="ignore").strip().lower()
        if sec_name not in STANDARD_SECTIONS:
            nonstd_sections += 1
        if sec_name == ".rsrc":
            rsrc_entropy = ent
            rsrc_raw_bytes += s.SizeOfRawData

        sec_span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= ep < (s.VirtualAddress + sec_span):
            entry_in_exec = 1 if is_exec else 0
            entry_sec_entropy = ent
            entry_sec_wx = 1 if (is_write and is_exec) else 0
            entry_sec_idx = idx
            entry_offset_ratio = ((ep - s.VirtualAddress) / sec_span) if sec_span > 0 else 0.0

    total_raw = sum(raw_sizes)
    total_virt = sum(virt_sizes)
    n_sec = len(entropies)
    mean_ent = (sum(entropies) / n_sec) if n_sec > 0 else 0.0
    std_ent = math.sqrt(sum((e - mean_ent) ** 2 for e in entropies) / n_sec) if n_sec > 0 else 0.0
    if n_sec > 0 and std_ent > 1e-6:
        skew_ent = sum(((e - mean_ent) / std_ent) ** 3 for e in entropies) / n_sec
    else:
        skew_ent = 0.0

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
        # --- 27 Legacy v2 Header / Entropy / Import-Export Features ---
        "filesize": filesize,
        "file_entropy": head_entropy,
        "num_sections": pe.FILE_HEADER.NumberOfSections,
        "time_date_stamp": pe.FILE_HEADER.TimeDateStamp,
        "characteristics": pe.FILE_HEADER.Characteristics,
        "size_of_optional_header": pe.FILE_HEADER.SizeOfOptionalHeader,
        "entry_point": ep,
        "image_base": pe.OPTIONAL_HEADER.ImageBase,
        "subsystem": pe.OPTIONAL_HEADER.Subsystem,
        "dll_characteristics": pe.OPTIONAL_HEADER.DllCharacteristics,
        "size_of_image": pe.OPTIONAL_HEADER.SizeOfImage,
        "size_of_headers": size_of_headers,
        "max_section_entropy": max(entropies) if entropies else 0.0,
        "min_section_entropy": min(entropies) if entropies else 0.0,
        "mean_section_entropy": mean_ent,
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

    # --- 100 Win32 & NT API Flags (25 Legacy v2 + 75 New v3) ---
    for api in ALL_TRACKED_APIS:
        row[f"imports_{api}"] = 1 if api in imported_apis else 0

    # --- 7 Behavioral API Cluster Aggregations ---
    total_susp = 0
    for cname, api_set in API_CLUSTERS.items():
        cnt = sum(1 for a in api_set if a in imported_apis)
        row[f"api_cluster_{cname}"] = cnt
        total_susp += cnt
    row["suspicious_api_ratio"] = (total_susp / total_imports) if total_imports > 0 else 0.0

    # --- 20 PE-bear Forensics, Authenticode & SIG.txt Features ---
    row.update(inspect_authenticode_and_sigs(pe, raw_bytes))

    # --- 18 Deep Section Geometry & Entry-Point Forensics ---
    row.update({
        "std_section_entropy": std_ent,
        "skew_section_entropy": skew_ent,
        "entropy_range_sections": (max(entropies) - min(entropies)) if entropies else 0.0,
        "entry_in_exec_section": entry_in_exec,
        "entry_section_entropy": entry_sec_entropy,
        "entry_section_wx": entry_sec_wx,
        "entry_section_index": entry_sec_idx,
        "entry_offset_ratio": entry_offset_ratio,
        "zero_raw_sections": zero_raw_sections,
        "nonstandard_section_names": nonstd_sections,
        "writable_section_count": writable_sections,
        "exec_section_count": exec_sections,
        "readonly_section_count": readonly_sections,
        "max_section_virt_raw_diff": max(virt_raw_diffs) if virt_raw_diffs else 0,
        "mean_section_virt_raw_ratio": (sum(virt_raw_ratios) / len(virt_raw_ratios)) if virt_raw_ratios else 0.0,
        "max_section_raw_ratio": (max(raw_sizes) / filesize) if (raw_sizes and filesize > 0) else 0.0,
        "code_to_filesize_ratio": (code_raw_bytes / filesize) if filesize > 0 else 0.0,
        "rsrc_to_filesize_ratio": (rsrc_raw_bytes / filesize) if filesize > 0 else 0.0,
    })

    # --- 71 Capstone Opcode, Bigram & CFG Features (26 Legacy v2 + 45 New v3) ---
    row.update(disassemble_and_cfg(pe))

    # --- 35 Sliding Entropy, Byte Moments & String IOC Telemetry ---
    row.update(extract_byte_and_string_telemetry(raw_bytes, head_entropy, overlay_offset, size_of_headers))

    pe.close()
    assert len(row) == 278, f"Expected 278 features, got {len(row)}"
    return row


def _worker_task(args: tuple[Path, int]) -> dict | None:
    file_path, label = args
    feats = extract_binary_features_v3(file_path)
    if feats is None:
        return None
    record = {"filename": file_path.name}
    record.update(feats)
    record["label"] = label
    return record


# =============================================================================
# 5. Parallel Corpus Extraction Runner
# =============================================================================

def main() -> None:
    benign_dir = Path("data/benign")
    malicious_dir = Path("data/malicious")
    tasks = [(f, 0) for f in benign_dir.glob("*") if f.is_file()] + \
            [(f, 1) for f in malicious_dir.glob("*.bin") if f.is_file()]

    max_workers = min(4, os.cpu_count() or 2)
    batch_size = max_workers * 8
    print(f"[*] Extracting 278 features (78 v2 + 200 v3) from {len(tasks)} binaries ({max_workers} workers)...")

    records = []
    idx = 0
    with ProcessPoolExecutor(max_workers=max_workers) as executor:
        for start in range(0, len(tasks), batch_size):
            batch = tasks[start : start + batch_size]
            futures = {executor.submit(_worker_task, task): task for task in batch}
            for fut in as_completed(futures):
                idx += 1
                try:
                    res = fut.result()
                except MemoryError as exc:
                    raise MemoryError(f"Memory exhausted while processing {futures[fut][0]}") from exc
                if res:
                    records.append(res)
                if idx % 500 == 0 or idx == len(tasks):
                    print(f"    -> Parsed [{idx}/{len(tasks)}] binaries...")

    df = pd.DataFrame(records).fillna(0)
    out_csv = Path("dataset_v3.csv")
    df.to_csv(out_csv, index=False)

    feature_cols = [c for c in df.columns if c not in ("filename", "label")]
    schema_path = Path("models/artifacts/feature_columns_v3.json")
    schema_path.parent.mkdir(parents=True, exist_ok=True)
    schema_path.write_text(json.dumps(feature_cols, indent=2), encoding="utf-8")

    print(
        f"\n[+] Saved {out_csv} | Shape: {df.shape} ({len(feature_cols)} features) | "
        f"Benign: {(df['label'] == 0).sum()} | Malicious: {(df['label'] == 1).sum()}"
    )
    print(f"[+] Saved canonical feature schema -> {schema_path}")


if __name__ == "__main__":
    main()