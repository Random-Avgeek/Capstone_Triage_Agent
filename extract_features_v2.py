import math
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed
import pefile
import pandas as pd
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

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
        if s.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            code_bytes = s.get_data()[:16384]
            break
    if not code_bytes:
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

def parse_single_binary(args: tuple):
    file_path, label = args
    try:
        raw_bytes = file_path.read_bytes()
        pe = pefile.PE(data=raw_bytes, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        ])
    except Exception:
        return None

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
        "filename": file_path.name,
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
    row["label"] = label
    pe.close()
    return row

def main():
    tasks = [(f, 0) for f in Path("data/benign").glob("*") if f.is_file()] + \
            [(f, 1) for f in Path("data/malicious").glob("*.bin") if f.is_file()]
    print(f"[*] Extracting 78 static + disassembly features from {len(tasks)} binaries...")

    records = []
    max_workers = 2
    batch_size = max_workers * 2
    idx = 0
    with ProcessPoolExecutor(max_workers=max_workers) as executor:
        for start in range(0, len(tasks), batch_size):
            batch = tasks[start:start + batch_size]
            futures = {
                executor.submit(parse_single_binary, task): task
                for task in batch
            }
            for fut in as_completed(futures):
                idx += 1
                try:
                    res = fut.result()
                except MemoryError as exc:
                    file_path = futures[fut][0]
                    raise MemoryError(
                        f"Memory exhausted while processing {file_path}"
                    ) from exc
                if res:
                    records.append(res)
                if idx % 500 == 0 or idx == len(tasks):
                    print(f"    -> Parsed [{idx}/{len(tasks)}] binaries...")

    df = pd.DataFrame(records).fillna(0)
    df.to_csv("dataset_v2.csv", index=False)
    print(f"\n[+] Saved dataset_v2.csv | Shape: {df.shape} | Benign: {(df['label']==0).sum()} | Malicious: {(df['label']==1).sum()}")

if __name__ == "__main__":
    main()