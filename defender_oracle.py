import re
import subprocess
import threading
from pathlib import Path

_DEFENDER_LOCK = threading.Lock()
_THREAT_RE = re.compile(r"Threat\s*:\s*(.+)", re.I)


def find_mpcmdrun() -> Path | None:
    """Locate the newest Microsoft Defender MpCmdRun.exe binary on Windows."""
    platform_root = Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform")
    if platform_root.exists():
        candidates = sorted(
            platform_root.glob("*/MpCmdRun.exe"),
            key=lambda p: p.parent.name,
            reverse=True,
        )
        if candidates:
            return candidates[0]

    legacy = Path(r"C:\Program Files\Windows Defender\MpCmdRun.exe")
    return legacy if legacy.exists() else None


def scan_with_defender(file_path: str | Path, timeout_sec: int = 25) -> dict:
    """
    Run a non-destructive single-file Microsoft Defender scan (-DisableRemediation).
    Ignores folder exclusions without quarantining or modifying the target binary.
    """
    target = Path(file_path).resolve()
    exe = find_mpcmdrun()
    if exe is None or not target.exists():
        return {
            "available": False,
            "verdict": "UNAVAILABLE",
            "threat_name": None,
            "exit_code": -1,
            "detail": "MpCmdRun.exe or target file not found",
        }

    cmd = [
        str(exe),
        "-Scan",
        "-ScanType",
        "3",
        "-File",
        str(target),
        "-DisableRemediation",
    ]

    with _DEFENDER_LOCK:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired:
            return {
                "available": True,
                "verdict": "TIMEOUT",
                "threat_name": None,
                "exit_code": -2,
                "detail": f"Defender scan exceeded {timeout_sec}s",
            }
        except Exception as exc:
            return {
                "available": False,
                "verdict": "ERROR",
                "threat_name": None,
                "exit_code": -3,
                "detail": str(exc),
            }

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    threat_match = _THREAT_RE.search(output)
    threat_name = threat_match.group(1).strip() if threat_match else None

    if proc.returncode == 0:
        return {
            "available": True,
            "verdict": "CLEAN",
            "threat_name": None,
            "exit_code": 0,
            "detail": "No threats detected by Microsoft Defender",
        }

    if proc.returncode == 2 and (threat_name or "found" in output.lower()):
        return {
            "available": True,
            "verdict": "MALICIOUS",
            "threat_name": threat_name or "Defender.Generic.Detection",
            "exit_code": 2,
            "detail": output,
        }

    return {
        "available": True,
        "verdict": "SCAN_ERROR",
        "threat_name": None,
        "exit_code": proc.returncode,
        "detail": output or f"MpCmdRun exited with code {proc.returncode}",
    }