from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass

from ax_nmap import __version__


@dataclass
class DependencyStatus:
    name: str
    available: bool
    detail: str


def get_nmap_status() -> tuple[bool, str, str]:
    binary = shutil.which("nmap")
    if not binary:
        return False, "not installed", "Nmap tidak ditemukan di PATH. Jalankan bash installer.sh."
    try:
        proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=8, check=False)
        first = (proc.stdout or proc.stderr).splitlines()[0].strip()
        return proc.returncode == 0, first, binary
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, "version check failed", str(exc)


def dependency_health() -> list[DependencyStatus]:
    ok, detail, _ = get_nmap_status()
    try:
        import socks  # type: ignore  # optional PySocks dependency
        socks_detail = getattr(socks, "__version__", "terpasang")
        socks_ok = True
    except ImportError:
        socks_detail = "tidak terpasang (opsional; SOCKS5 check nonaktif)"
        socks_ok = False
    return [
        DependencyStatus("Python", sys.version_info >= (3, 10), platform.python_version()),
        DependencyStatus("Nmap", ok, detail),
        DependencyStatus("PySocks (opsional)", socks_ok, str(socks_detail)),
        DependencyStatus("Termux", bool(os.environ.get("PREFIX", "").startswith("/data/data/com.termux")), os.environ.get("PREFIX", "Tidak terdeteksi")),
    ]


def device_summary() -> dict[str, str]:
    try:
        import android
        android_name = str(getattr(android, "__name__", "Android"))
    except Exception:
        android_name = "Android/OS tidak terdeteksi via modul"
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "termux": "Ya" if os.environ.get("PREFIX", "").startswith("/data/data/com.termux") else "Tidak terdeteksi",
        "root": "Ya" if hasattr(os, "geteuid") and os.geteuid() == 0 else "Tidak",
        "toolkit": __version__,
        "android": android_name,
    }


def check_update(release_api_url: str) -> tuple[str, str]:
    """Check a user-configured HTTPS JSON release endpoint; never auto-installs."""
    if not release_api_url:
        return "not-configured", "URL rilis belum dikonfigurasi di config/config.json."
    import json
    import urllib.request
    from urllib.parse import urlsplit
    parsed = urlsplit(release_api_url)
    if parsed.scheme != "https" or not parsed.netloc:
        return "invalid-url", "Endpoint update harus berupa URL HTTPS yang valid."
    req = urllib.request.Request(release_api_url, headers={"User-Agent": "AX-NMAP-Toolkit/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            data = json.loads(response.read(256_000).decode("utf-8"))
        latest = str(data.get("tag_name") or data.get("version") or "").lstrip("v")
        if not latest:
            return "unknown", "Endpoint tidak menyediakan tag_name atau version."
        from ax_nmap import __version__
        if latest == __version__:
            return "current", f"Versi {__version__} sudah sesuai dengan endpoint rilis."
        return "available", f"Versi endpoint: {latest}; versi lokal: {__version__}. Periksa rilis secara manual sebelum memperbarui."
    except Exception as exc:
        return "error", f"Pemeriksaan update gagal: {exc}"
