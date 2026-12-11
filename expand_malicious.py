import io
import re
import sys
import zipfile
import hashlib
import requests
import pefile
import urllib3
from pathlib import Path

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
try:
    import truststore
    truststore.inject_into_ssl()
except Exception:
    pass
BASE_DIR = Path(__file__).resolve().parent
TARGET_DIR = BASE_DIR / "data" / "malicious"
TARGET_TOTAL = 3000

MB_DAILY_URL = "https://datalake.abuse.ch/malware-bazaar/daily/"
THEZOO_TREE_API = "https://api.github.com/repos/ytisf/theZoo/git/trees/master?recursive=1"
THEZOO_RAW_BASE = "https://raw.githubusercontent.com/ytisf/theZoo/master/"
HEADERS = {"User-Agent": "Mozilla/5.0"}

SESSION = requests.Session()
SESSION.headers.update(HEADERS)
SESSION.verify = False

def get_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def get_sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def is_valid_pe_bytes(data: bytes) -> bool:
    if len(data) < 512 or data[:2] != b"MZ":
        return False
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.close()
        return True
    except Exception:
        return False

def download_with_progress(url: str, label: str) -> bytes:
    resp = SESSION.get(url, stream=True, timeout=60)
    resp.raise_for_status()
    total = int(resp.headers.get("content-length", 0))
    buf = io.BytesIO()
    downloaded = 0
    for chunk in resp.iter_content(chunk_size=131072):
        if chunk:
            buf.write(chunk)
            downloaded += len(chunk)
            mb_done = downloaded / (1024 * 1024)
            if total > 0:
                pct = (downloaded / total) * 100
                sys.stdout.write(f"\r    [{label}] {mb_done:.1f} MB / {total/(1024*1024):.1f} MB ({pct:.0f}%)")
            else:
                sys.stdout.write(f"\r    [{label}] {mb_done:.1f} MB downloaded...")
            sys.stdout.flush()
    print()
    return buf.getvalue()

def extract_pe_from_zip(raw_bytes: bytes, passwords: list, seen_hashes: set, count: int, tag: str) -> int:
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for member in zf.infolist():
                if count >= TARGET_TOTAL or member.is_dir():
                    continue
                payload = None
                for pwd in passwords:
                    try:
                        payload = zf.read(member.filename, pwd=pwd)
                        break
                    except Exception:
                        continue
                if not payload:
                    continue
                if member.filename.lower().endswith(".zip"):
                    count = extract_pe_from_zip(payload, passwords, seen_hashes, count, tag)
                    continue
                if is_valid_pe_bytes(payload):
                    fhash = get_sha256_bytes(payload)
                    if fhash not in seen_hashes:
                        stem = Path(member.filename).stem
                        out_path = TARGET_DIR / f"{stem}_{fhash[:8]}.bin"
                        out_path.write_bytes(payload)
                        seen_hashes.add(fhash)
                        count += 1
                        print(f"    [+] ({count}/{TARGET_TOTAL}) Saved {out_path.name} [{tag}]")
    except Exception:
        pass
    return count

def pull_malwarebazaar_daily(seen_hashes: set, count: int) -> int:
    print("[*] Fetching MalwareBazaar daily batch index...")
    try:
        html = SESSION.get(MB_DAILY_URL, timeout=30).text
        zips = sorted(set(re.findall(r'href="(\d{4}-\d{2}-\d{2}\.zip)"', html)), reverse=True)
        if not zips:
            print("[!] No zip links found (network/firewall may be blocking datalake.abuse.ch — try a mobile hotspot).")
            return count
        print(f"[*] Found {len(zips)} daily archives. Pulling latest batches...")
        for zname in zips[:30]:
            if count >= TARGET_TOTAL:
                break
            raw_zip = download_with_progress(MB_DAILY_URL + zname, f"MalwareBazaar {zname}")
            count = extract_pe_from_zip(raw_zip, [b"infected"], seen_hashes, count, "MB-Daily")
    except Exception as e:
        print(f"[!] MalwareBazaar feed skipped: {e}")
    return count

def pull_thezoo_selective(seen_hashes: set, count: int) -> int:
    if count >= TARGET_TOTAL:
        return count
    print("\n[*] Querying theZoo file tree API for Windows PE families...")
    tree = requests.get(THEZOO_TREE_API, headers=HEADERS, timeout=30).json().get("tree", [])
    zip_paths = [item["path"] for item in tree if item["path"].startswith("malware/Binaries/") and item["path"].endswith(".zip")]
    pass_map = {item["path"]: item["path"] for item in tree if item["path"].startswith("malware/Binaries/") and item["path"].endswith(".pass")}

    for zpath in zip_paths:
        if count >= TARGET_TOTAL:
            break
        folder = str(Path(zpath).parent).replace("\\", "/")
        passwords = [b"infected", b"malware", b"virus"]
        for p_key in pass_map:
            if p_key.startswith(folder + "/"):
                try:
                    custom_pwd = requests.get(THEZOO_RAW_BASE + p_key, headers=HEADERS, timeout=15).content.strip()
                    if custom_pwd:
                        passwords.insert(0, custom_pwd)
                except Exception:
                    pass
        try:
            raw_zip = requests.get(THEZOO_RAW_BASE + zpath, headers=HEADERS, timeout=30).content
            count = extract_pe_from_zip(raw_zip, passwords, seen_hashes, count, Path(folder).name)
        except Exception:
            continue
    return count

def main():
    seen_hashes = {get_sha256_file(f) for f in TARGET_DIR.glob("*.bin") if f.is_file()}
    count = len(seen_hashes)
    print(f"[*] Starting Malicious Expansion | Current: {count} | Target: {TARGET_TOTAL}")

    count = pull_malwarebazaar_daily(seen_hashes, count)
    count = pull_thezoo_selective(seen_hashes, count)

    print(f"\n[+] Malicious expansion finished! Total unique .bin samples: {count}")

if __name__ == "__main__":
    main()