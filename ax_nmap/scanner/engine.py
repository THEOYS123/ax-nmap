from __future__ import annotations

import os
import queue
import ipaddress
import socket
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Any

from ax_nmap.core.config import ConfigManager
from ax_nmap.core.logger import get_logger
from ax_nmap.core.paths import SCANS_DIR, ensure_directories
from ax_nmap.core.system import get_nmap_status
from ax_nmap.core.validation import normalize_ports, normalize_target
from .analyzer import analyze_scan
from .parser import parse_nmap_xml

SAFE_NSE_SCRIPTS = {
    "ssl-cert", "http-headers",
    "ssh2-enum-algos", "smb-protocols", "smb2-security-mode", "dns-recursion"
}
PROFILES = {"quick", "standard", "comprehensive", "tcp", "udp", "service", "discovery", "custom"}


class ScanError(RuntimeError):
    pass


class NmapEngine:
    def __init__(self, config: ConfigManager | None = None) -> None:
        self.config = config or ConfigManager()
        self.logger = get_logger("ax_nmap.scanner")

    @staticmethod
    def _is_root() -> bool:
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def build_command(self, target: str, profile: str, xml_path: Path, ports: str | None = None,
                      use_nse: bool = False, os_detect: bool = False) -> list[str]:
        ok, _, binary = get_nmap_status()
        if not ok:
            raise ScanError("Nmap belum tersedia. Jalankan bash installer.sh.")
        clean_target = normalize_target(target, int(self.config.data.get("max_cidr_hosts", 16)))
        profile = profile.lower()
        if "/" not in clean_target:
            try:
                ipaddress.ip_address(clean_target)
            except ValueError:
                try:
                    resolved = {entry[4][0] for entry in socket.getaddrinfo(clean_target, None)}
                except socket.gaierror as exc:
                    raise ScanError(f"Hostname tidak dapat di-resolve: {exc}") from exc
                max_hosts = int(self.config.data.get("max_cidr_hosts", 16))
                if not resolved or len(resolved) > max_hosts:
                    raise ScanError(f"Hostname harus resolve ke 1–{max_hosts} alamat; hasil saat ini: {len(resolved)}.")
                if profile == "comprehensive" and len(resolved) != 1:
                    raise ScanError("Comprehensive scan hanya untuk satu alamat host; gunakan alamat IP tunggal.")
        if profile not in PROFILES:
            raise ScanError(f"Profil tidak dikenal: {profile}")
        cmd = [binary, "-n", "--reason", "--stats-every", "2s", "--max-retries", "2", "-oX", str(xml_path)]
        if profile == "quick":
            cmd += ["-T3", "-F", "-sT"]
        elif profile == "standard":
            cmd += ["-T3", "-sT", "-sV", "--version-light", "--top-ports", "1000"]
        elif profile == "comprehensive":
            if "/" in clean_target:
                raise ScanError("Comprehensive scan hanya diizinkan untuk satu host, bukan CIDR.")
            cmd += ["-T3", "-sT", "-sV", "--version-light", "-p-"]
        elif profile == "tcp":
            cmd += ["-T3", "-sT", "-p", normalize_ports(ports or self.config.data.get("default_ports", "1-1024"))]
        elif profile == "udp":
            if not self._is_root():
                raise ScanError("UDP scan Nmap membutuhkan hak raw-packet/root pada kebanyakan perangkat. Termux tanpa root tidak dapat menjalankannya secara andal.")
            cmd += ["-T2", "-sU", "-sV", "--version-light", "--top-ports", "20"]
        elif profile == "service":
            cmd += ["-T3", "-sT", "-sV", "--version-light", "--top-ports", "200"]
        elif profile == "discovery":
            cmd += ["-T3", "-sn", "-PS80,443", "-PA80,443"]
        elif profile == "custom":
            cmd += ["-T3", "-sT", "-sV", "--version-light", "-p", normalize_ports(ports or "22,53,80,443,8080,8443")]
        if os_detect:
            if self._is_root():
                cmd += ["-O"]
            else:
                self.logger.warning("OS detection dilewati: membutuhkan raw-packet/root pada lingkungan ini.")
        if use_nse:
            configured = self.config.data.get("nse_scripts", [])
            selected = [name for name in configured if name in SAFE_NSE_SCRIPTS]
            if selected:
                cmd += ["--script-timeout", "30s", "--script", ",".join(selected)]
        cmd.append(clean_target)
        return cmd

    def run(self, target: str, profile: str = "standard", ports: str | None = None,
            use_nse: bool = True, os_detect: bool = False,
            progress: Callable[[str], None] | None = None) -> dict[str, Any]:
        ensure_directories()
        SCANS_DIR.mkdir(parents=True, exist_ok=True)
        target = normalize_target(target, int(self.config.data.get("max_cidr_hosts", 16)))
        profile = profile.lower()
        scan_id = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        xml_path = SCANS_DIR / f"{scan_id}.xml"
        log_path = SCANS_DIR / f"{scan_id}.log"
        cmd = self.build_command(target, profile, xml_path, ports, use_nse, os_detect)
        if os_detect and not self._is_root() and progress:
            progress("OS detection dilewati: Nmap membutuhkan raw-packet/root pada perangkat ini.")
        timeout = int(self.config.data.get("comprehensive_timeout_seconds", 1800) if profile == "comprehensive" else self.config.data.get("scan_timeout_seconds", 900))
        self.logger.info("Starting scan id=%s target=%s profile=%s", scan_id, target, profile)
        if progress:
            progress("Menjalankan: " + " ".join(cmd[:-1]) + " [target tersimpan]")
        started = time.time()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                encoding="utf-8", errors="replace", bufsize=1)
        lines: queue.Queue[str | None] = queue.Queue()

        def reader() -> None:
            try:
                assert proc.stdout is not None
                for line in proc.stdout:
                    lines.put(line.rstrip("\n"))
            finally:
                lines.put(None)

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        eof = False
        with log_path.open("w", encoding="utf-8") as log_file:
            try:
                while proc.poll() is None or not eof:
                    if time.time() - started > timeout:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                        raise ScanError(f"Scan melewati timeout {timeout} detik dan dihentikan.")
                    try:
                        line = lines.get(timeout=0.5)
                    except queue.Empty:
                        continue
                    if line is None:
                        eof = True
                        continue
                    log_file.write(line + "\n")
                    log_file.flush()
                    if progress and line.strip():
                        progress(line.strip()[:240])
                if proc.stdout is not None:
                    proc.stdout.close()
                thread.join(timeout=2)
            except KeyboardInterrupt:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                self.logger.warning("Scan dibatalkan pengguna: %s", scan_id)
                raise ScanError("Scan dibatalkan pengguna (Ctrl+C).")
        return_code = proc.wait()
        elapsed = round(time.time() - started, 2)
        if return_code != 0:
            detail = log_path.read_text(encoding="utf-8", errors="replace")[-1200:]
            raise ScanError(f"Nmap berhenti dengan kode {return_code}. Detail: {detail}")
        if not xml_path.exists() or xml_path.stat().st_size == 0:
            raise ScanError("Nmap selesai tetapi file XML tidak ditemukan atau kosong.")
        try:
            parsed = parse_nmap_xml(xml_path)
        except Exception as exc:
            raise ScanError(f"Gagal membaca XML hasil Nmap: {exc}") from exc
        analysis = analyze_scan(parsed)
        result = {
            "scan_id": scan_id,
            "target": target,
            "profile": profile,
            "created_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "elapsed_seconds": elapsed,
            "nmap_version": parsed.get("version", "unknown"),
            "command": cmd[:-1] + [target],
            "xml_file": str(xml_path),
            "log_file": str(log_path),
            "scan": parsed,
            "analysis": analysis,
        }
        self.logger.info("Scan complete id=%s elapsed=%ss", scan_id, elapsed)
        return result
