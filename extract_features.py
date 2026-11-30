import os
import math
from pathlib import Path
import pefile
import pandas as pd

# High-risk Win32 APIs frequently leveraged by malware
SUSPICIOUS_APIS = {
    "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", 
    "CreateRemoteThread", "OpenProcess", "IsDebuggerPresent", 
    "InternetOpenA", "HttpOpenRequestA", "URLDownloadToFileA", 
    "RegSetValueExA", "CreateServiceA", "ShellExecuteA"
}

def calculate_entropy(data: bytes) -> float:
    """Calculates standard Shannon entropy of a byte sequence (0.0 to 8.0)."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1
    for count in byte_counts:
        if count > 0:
            p_x = count / length
            entropy -= p_x * math.log2(p_x)
    return entropy

def extract_file_features(file_path: Path, label: int) -> dict:
    """Parses a single PE binary and extracts structural & semantic features."""
    try:
        pe = pefile.PE(file_path, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']
        ])
    except Exception:
        # Skip severely malformed or non-PE files
        return None

    features = {
        "filename": file_path.name,
        "filesize": file_path.stat().st_size,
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
    }

    # Section Entropy & Raw Sizes
    entropies = []
    raw_sizes = []
    for section in pe.sections:
        entropies.append(section.get_entropy())
        raw_sizes.append(section.SizeOfRawData)

    features["max_section_entropy"] = max(entropies) if entropies else 0.0
    features["min_section_entropy"] = min(entropies) if entropies else 0.0
    features["mean_section_entropy"] = sum(entropies) / len(entropies) if entropies else 0.0
    features["total_raw_size"] = sum(raw_sizes) if raw_sizes else 0

    # API Import Analysis
    imported_apis = set()
    total_imports = 0
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                total_imports += 1
                if imp.name:
                    imported_apis.add(imp.name.decode(errors="ignore"))

    features["total_imports"] = total_imports
    
    # Binary flags for monitored suspicious APIs
    for api in SUSPICIOUS_APIS:
        features[f"imports_{api}"] = 1 if api in imported_apis else 0

    features["label"] = label  # 0 = Benign, 1 = Malicious
    return features

def build_dataset():
    benign_dir = Path("data/benign")
    malicious_dir = Path("data/malicious")

    records = []

    print("[*] Processing benign files...")
    for f in benign_dir.glob("*.exe"):
        row = extract_file_features(f, label=0)
        if row:
            records.append(row)

    print("[*] Processing malicious files...")
    for f in malicious_dir.glob("*.bin"):
        row = extract_file_features(f, label=1)
        if row:
            records.append(row)

    df = pd.DataFrame(records)
    output_path = "dataset.csv"
    df.to_csv(output_path, index=False)

    print(f"\n[+] Extraction Complete! Saved {len(df)} parsed rows to {output_path}")
    print(f"    - Benign samples parsed: {(df['label'] == 0).sum()}")
    print(f"    - Malicious samples parsed: {(df['label'] == 1).sum()}")
    print(f"    - Total features extracted: {df.shape[1] - 2}")

if __name__ == "__main__":
    build_dataset()