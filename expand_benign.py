import os
import shutil
import hashlib
import pefile
from pathlib import Path

TARGET_DIR = Path(__file__).resolve().parent / "data" / "benign"
TARGET_DIR.mkdir(parents=True, exist_ok=True)
TARGET_TOTAL = 900
MIN_SIZE = 20 * 1024        # 20 KB
MAX_SIZE = 25 * 1024 * 1024 # 25 MB

SEARCH_PATHS = [
    Path(r"C:\Windows\System32"),
    Path(r"C:\Windows\SysWOW64"),
    Path(r"C:\Program Files"),
    Path(r"C:\Program Files (x86)"),
    Path(os.path.expandvars(r"%LOCALAPPDATA%\Programs")),
]

def get_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def is_valid_pe(path: Path) -> bool:
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.close()
        return True
    except Exception:
        return False

def harvest_benign():
    seen_hashes = {get_sha256(f) for f in TARGET_DIR.glob("*") if f.is_file()}
    current_count = len(seen_hashes)
    print(f"[*] Existing unique benign samples: {current_count} | Target: {TARGET_TOTAL}")

    for base_dir in SEARCH_PATHS:
        if current_count >= TARGET_TOTAL or not base_dir.exists():
            continue
        print(f"[*] Scanning {base_dir}...")
        for root, _, files in os.walk(base_dir):
            if current_count >= TARGET_TOTAL:
                break
            for fname in files:
                if not fname.lower().endswith((".exe", ".dll")):
                    continue
                src = Path(root) / fname
                try:
                    size = src.stat().st_size
                    if not (MIN_SIZE <= size <= MAX_SIZE):
                        continue
                    file_hash = get_sha256(src)
                    if file_hash in seen_hashes or not is_valid_pe(src):
                        continue

                    dest = TARGET_DIR / f"{src.stem}_{file_hash[:8]}{src.suffix.lower()}"
                    shutil.copy2(src, dest)
                    seen_hashes.add(file_hash)
                    current_count += 1

                    if current_count % 100 == 0:
                        print(f"    -> Collected {current_count}/{TARGET_TOTAL} benign samples...")
                except (PermissionError, OSError):
                    continue

    print(f"\n[+] Benign expansion complete! Total unique PE binaries: {current_count}")

if __name__ == "__main__":
    harvest_benign()