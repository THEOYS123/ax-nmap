from __future__ import annotations

import argparse
import json
import os
import sys
import ipaddress
import subprocess
import ssl
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from ax_nmap import __version__
from ax_nmap.core.config import ConfigManager
from ax_nmap.core.logger import get_logger
from ax_nmap.core.paths import HISTORY_DIR, REPORTS_DIR, ensure_directories
from ax_nmap.core.system import check_update, dependency_health, device_summary, get_nmap_status
from ax_nmap.core.targets import TargetManager
from ax_nmap.core.validation import ValidationError, normalize_ports, normalize_target
from ax_nmap.network.utils import dns_lookup, http_header_check, network_information, ssl_information
from ax_nmap.proxy.manager import ProxyManager
from ax_nmap.reports.generator import generate_reports
from ax_nmap.scanner.engine import NmapEngine, ScanError

RESET = "\033[0m"
COLORS = {"cyan": "\033[96m", "blue": "\033[94m", "green": "\033[92m", "yellow": "\033[93m", "red": "\033[91m", "dim": "\033[2m"}


def paint(text: str, color: str) -> str:
    return f"{COLORS.get(color, '')}{text}{RESET}" if sys.stdout.isatty() else text


def print_header() -> None:
    ok, version, _ = get_nmap_status()
    nmap_text = version if ok else "Belum terpasang"
    print(paint(r"""
   ___  __  __      _   _ __  __ ___   _   _   _ ___ _____
  / _ \|  \/  |    | \ | |  \/  |   \ / \ | \ | |_ _| ____|
 | | | | |\/| |____|  \| | |\/| | |) / _ \|  \| || ||  _|
 | |_| | |  | |____| |\  | |  | |  __/ ___ \ |\  || || |___
  \___/|_|  |_|    |_| \_|_|  |_|_| /_/   \_\_| \_|___|_____|
""", "cyan"))
    print(paint(f"AX NMAP TOOLKIT v{__version__}", "blue") + "  |  Authorized Network Security Assessment")
    print(f"Nmap: {nmap_text}")
    print("=" * 68)


def _history_path() -> Path:
    ensure_directories()
    return HISTORY_DIR / "scans.json"


def load_history() -> list[dict[str, Any]]:
    path = _history_path()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def save_history_entry(result: dict[str, Any]) -> None:
    path = _history_path()
    history = load_history()
    history.append({key: result.get(key) for key in ("scan_id", "target", "profile", "created_at", "elapsed_seconds", "analysis")})
    path.write_text(json.dumps(history[-500:], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def target_is_authorized(target: str, manager: TargetManager) -> str:
    clean = normalize_target(target)
    if not manager.is_authorized(clean):
        raise ValueError("Target belum ada di Target Manager. Daftarkan target dan pastikan Anda pemiliknya atau memiliki izin tertulis.")
    return clean


def _augment_checks(result: dict[str, Any]) -> None:
    """Run passive-ish HTTP HEAD/TLS handshakes only against open, authorized target services."""
    extras: list[dict[str, Any]] = []
    for host in result.get("scan", {}).get("hosts", []):
        address = next((a.get("address") for a in host.get("addresses", []) if a.get("type") in {"ipv4", "ipv6"}), None)
        if not address:
            continue
        input_target = str(result.get("target", ""))
        try:
            ipaddress.ip_address(input_target)
            target_is_hostname = False
        except ValueError:
            target_is_hostname = "/" not in input_target
        check_host = input_target if target_is_hostname else address
        for port in host.get("ports", []):
            if port.get("state") != "open" or port.get("protocol") != "tcp":
                continue
            number = int(port.get("port", 0))
            service = str(port.get("service", {}).get("name", "")).lower()
            if service in {"http", "https", "http-proxy"} or number in {80, 443, 8080, 8443}:
                scheme = "https" if number in {443, 8443} or service == "https" else "http"
                check = http_header_check(check_host, number, scheme)
                extras.append({"type": "http_headers", **check})
                if check.get("checks"):
                    for item in check["checks"]:
                        if item.get("header") == "strict-transport-security" and scheme != "https":
                            continue
                        if not item.get("present"):
                            finding = {
                                "severity": item["severity"],
                                "title": f"HTTP header belum terpasang: {item['header']}",
                                "evidence": f"{check.get('url')} merespons status {check.get('status')}; header {item['header']} tidak terlihat pada respons HEAD.",
                                "confidence": "Sedang",
                                "remediation": item["recommendation"],
                            }
                            result["analysis"]["findings"].append(finding)
                            result["analysis"]["severity_counts"][item["severity"]] = result["analysis"]["severity_counts"].get(item["severity"], 0) + 1
            if number in {443, 8443} or service == "https":
                tls_result = ssl_information(check_host, number)
                extras.append({"type": "tls", **tls_result})
                if tls_result.get("verified"):
                    tls_version = str(tls_result.get("tls_version") or "")
                    cipher = tls_result.get("cipher")
                    cipher_bits = cipher[2] if isinstance(cipher, (tuple, list)) and len(cipher) > 2 else None
                    if tls_version in {"SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
                        result["analysis"]["findings"].append({
                            "severity": "MEDIUM", "title": "Versi TLS lama dinegosiasikan",
                            "evidence": f"Handshake terverifikasi ke {check_host}:{number} menggunakan {tls_version}.",
                            "confidence": "Tinggi", "remediation": "Nonaktifkan SSLv3/TLS 1.0/1.1; gunakan TLS 1.2 atau TLS 1.3 sesuai kompatibilitas klien."
                        })
                        result["analysis"]["severity_counts"]["MEDIUM"] = result["analysis"]["severity_counts"].get("MEDIUM", 0) + 1
                    if isinstance(cipher_bits, int) and cipher_bits < 112:
                        result["analysis"]["findings"].append({
                            "severity": "MEDIUM", "title": "Cipher TLS dengan kekuatan kunci rendah dinegosiasikan",
                            "evidence": f"Cipher {cipher[0]} ternegosiasi dengan kekuatan {cipher_bits} bit.",
                            "confidence": "Tinggi", "remediation": "Konfigurasikan cipher modern dengan kekuatan kriptografi yang memadai."
                        })
                        result["analysis"]["severity_counts"]["MEDIUM"] = result["analysis"]["severity_counts"].get("MEDIUM", 0) + 1
                    not_after = tls_result.get("not_after")
                    if not_after:
                        try:
                            remaining_days = (ssl.cert_time_to_seconds(not_after) - time.time()) / 86400
                            if remaining_days < 0:
                                severity, title = "HIGH", "Sertifikat TLS sudah kedaluwarsa"
                            elif remaining_days <= 30:
                                severity, title = "LOW", "Sertifikat TLS segera kedaluwarsa"
                            else:
                                severity, title = "INFO", "Masa berlaku sertifikat TLS tercatat"
                            if severity != "INFO":
                                result["analysis"]["findings"].append({
                                    "severity": severity, "title": title,
                                    "evidence": f"Sertifikat pada {check_host}:{number}; batas berlaku: {not_after}.",
                                    "confidence": "Tinggi", "remediation": "Perbarui sertifikat melalui penyedia/CA resmi dan pastikan proses renewal otomatis berjalan."
                                })
                                result["analysis"]["severity_counts"][severity] = result["analysis"]["severity_counts"].get(severity, 0) + 1
                        except (ValueError, TypeError, OverflowError):
                            pass
    if extras:
        result["additional_checks"] = extras
        levels = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        findings = result["analysis"].get("findings", [])
        result["analysis"]["overall"] = max((f.get("severity", "INFO") for f in findings), key=lambda x: levels.get(x, 0), default="INFO")


def run_scan(target: str, profile: str, ports: str | None, use_nse: bool, os_detect: bool,
             allow_comprehensive: bool = False) -> dict[str, Any]:
    manager = TargetManager()
    clean = target_is_authorized(target, manager)
    if profile == "comprehensive" and not allow_comprehensive:
        raise ValueError("Comprehensive scan perlu konfirmasi eksplisit (--yes atau konfirmasi menu).")
    print(paint(f"[!] Target berizin terdaftar: {clean}", "yellow"))
    engine = NmapEngine()
    result = engine.run(clean, profile, ports, use_nse, os_detect, progress=lambda line: print(paint("[NMAP] " + line, "dim")))
    _augment_checks(result)
    report_paths = generate_reports(result)
    result["reports"] = report_paths
    save_history_entry(result)
    print(paint("\nScan selesai.", "green"))
    print(f"Host terdata: {len(result['scan'].get('hosts', []))} | Risiko tertinggi: {result['analysis'].get('overall', 'INFO')}")
    for key, path in report_paths.items():
        print(f"Report {key.upper()}: {path}")
    return result


def show_status() -> None:
    print_header()
    for key, value in device_summary().items():
        print(f"{key:12}: {value}")
    print("\nDependency health:")
    for dep in dependency_health():
        mark = paint("OK", "green") if dep.available else paint("CHECK", "yellow")
        print(f"  [{mark}] {dep.name}: {dep.detail}")
    proxy_manager = ProxyManager()
    records = proxy_manager.list_proxies()
    active = sum(1 for item in records if item.get("status") == "active")
    print(f"Proxy        : {'ENABLED' if proxy_manager.is_enabled() else 'DISABLED'} | {active} aktif / {len(records)} tersimpan (tidak digunakan Nmap)")
    print(f"Scan history : {len(load_history())} record")


def _target_menu() -> None:
    manager = TargetManager()
    while True:
        print("\nTARGET MANAGER")
        print("1. List target\n2. Tambah target berizin\n3. Hapus target\n0. Kembali")
        choice = input("Pilih: ").strip()
        if choice == "1":
            items = manager.list_targets()
            if not items:
                print("Belum ada target tersimpan.")
            for item in items:
                print(f"- {item['target']} | {item.get('label', '')} | {item.get('added_at', '')}")
        elif choice == "2":
            target = input("IP/hostname/CIDR kecil: ").strip()
            label = input("Label (opsional): ").strip()
            print("Pastikan target adalah milik Anda atau Anda memiliki izin pengujian.")
            if input("Ketik ADD AUTHORIZED TARGET untuk menyimpan: ").strip() != "ADD AUTHORIZED TARGET":
                print("Dibatalkan.")
                continue
            try:
                print("Tersimpan:", manager.add(target, label))
            except Exception as exc:
                print("Gagal:", exc)
        elif choice == "3":
            target = input("Target yang dihapus: ").strip()
            try:
                print("Dihapus." if manager.remove(target) else "Target tidak ditemukan.")
            except Exception as exc:
                print("Gagal:", exc)
        elif choice == "0":
            return


def _scan_menu() -> None:
    manager = TargetManager()
    targets = manager.list_targets()
    if not targets:
        print("Daftarkan target berizin di Target Manager terlebih dahulu.")
        return
    print("Target terdaftar:")
    for item in targets:
        print(f"- {item['target']} ({item.get('label', '-')})")
    target = input("Target: ").strip()
    profiles = "quick, standard, comprehensive, tcp, udp, service, discovery, custom"
    print("Profil:", profiles)
    profile = input("Pilih profil [standard]: ").strip().lower() or "standard"
    ports = None
    if profile in {"tcp", "custom"}:
        ports = input("Port [1-1024]: ").strip() or "1-1024"
    nse = input("Jalankan safe NSE checks? [Y/n]: ").strip().lower() != "n"
    os_detect = input("Coba OS detection (perlu root)? [y/N]: ").strip().lower() == "y"
    if profile == "comprehensive":
        print(paint("Comprehensive scan memeriksa seluruh port TCP pada satu host dan dapat berlangsung lama.", "yellow"))
    if input("Ketik SCAN untuk memulai: ").strip() != "SCAN":
        print("Dibatalkan.")
        return
    try:
        run_scan(target, profile, ports, nse, os_detect, allow_comprehensive=True)
    except Exception as exc:
        print(paint(f"Scan gagal: {exc}", "red"))


def _proxy_menu() -> None:
    manager = ProxyManager()
    while True:
        print("\nPROXY MANAGER (hanya pemeriksaan konektivitas ke example.com)")
        print("1. Import TXT\n2. Check proxy\n3. List\n4. Random pilih proxy aktif\n5. Bersihkan proxy tidak aktif\n6. Enable proxy selection\n7. Disable proxy selection\n0. Kembali")
        choice = input("Pilih: ").strip()
        try:
            if choice == "1":
                print("Proxy yang diterima: http://, https://, socks5://, socks5h:// (tanpa kredensial URL).")
                print("Path file TXT: ", end="")
                print(f"Ditambahkan: {manager.import_file(input().strip())}")
            elif choice == "2":
                for item in manager.check_all():
                    status = paint(item["status"].upper(), "green" if item["status"] == "active" else "red")
                    print(f"{status} {item['uri']} | {item.get('latency_ms')} ms | {item.get('detail')}")
            elif choice == "3":
                for item in manager.list_proxies():
                    print(f"{item.get('status'):<9} {item.get('uri')} {item.get('latency_ms')} ms")
            elif choice == "4":
                item = manager.choose_active()
                print("Proxy aktif terpilih:", item["uri"] if item else "Tidak ada proxy aktif.")
                print("Catatan: pemilihan ini tidak mengubah rute trafik Nmap atau scan target.")
            elif choice == "5":
                print(f"Dihapus: {manager.clear_inactive()} proxy tidak aktif.")
            elif choice == "6":
                manager.set_enabled(True)
                print("Pemilihan proxy aktif diizinkan untuk fitur yang mendukung proxy; Nmap tetap direct.")
            elif choice == "7":
                manager.set_enabled(False)
                print("Pemilihan proxy dinonaktifkan.")
            elif choice == "0":
                return
        except Exception as exc:
            print(paint(f"Error: {exc}", "red"))


def _config_menu() -> None:
    config = ConfigManager()
    while True:
        print("\nCONFIGURATION MANAGER")
        print(json.dumps(config.data, indent=2, ensure_ascii=False))
        print("1. Ubah default ports\n2. Ubah scan timeout (detik)\n3. Set release API URL\n0. Kembali")
        choice = input("Pilih: ").strip()
        try:
            if choice == "1":
                config.set_value("default_ports", input("Port list: ").strip())
            elif choice == "2":
                config.set_value("scan_timeout_seconds", input("Timeout 30–7200: ").strip())
            elif choice == "3":
                config.set_value("release_api_url", input("HTTPS release JSON URL (kosong untuk nonaktif): ").strip())
            elif choice == "0":
                return
        except Exception as exc:
            print("Gagal:", exc)


def interactive_menu() -> None:
    ensure_directories()
    while True:
        print_header()
        print("1. System & dependency status")
        print("2. Target Manager")
        print("3. Automated Scan")
        print("4. Scan History")
        print("5. Reports")
        print("6. Proxy Manager")
        print("7. Network Information")
        print("8. DNS Lookup")
        print("9. Configuration Manager")
        print("10. Update Checker")
        print("11. Repair / install dependencies")
        print("0. Exit")
        choice = input("\nAX-NMAP > ").strip()
        try:
            if choice == "1":
                show_status()
            elif choice == "2":
                _target_menu()
            elif choice == "3":
                _scan_menu()
            elif choice == "4":
                history = load_history()
                if not history:
                    print("Belum ada riwayat scan.")
                for entry in history[-20:][::-1]:
                    print(f"{entry.get('scan_id')} | {entry.get('target')} | {entry.get('profile')} | {entry.get('created_at')} | {entry.get('analysis', {}).get('overall')}")
            elif choice == "5":
                files = sorted(REPORTS_DIR.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True)
                for path in files[:30]:
                    print(f"{path.name} ({path.stat().st_size} bytes)")
                if not files:
                    print("Belum ada laporan.")
            elif choice == "6":
                _proxy_menu()
            elif choice == "7":
                print(json.dumps(network_information(), indent=2, ensure_ascii=False))
            elif choice == "8":
                print(json.dumps(dns_lookup(input("Hostname/IP: ").strip()), indent=2, ensure_ascii=False))
            elif choice == "9":
                _config_menu()
            elif choice == "10":
                status, message = check_update(ConfigManager().data.get("release_api_url", ""))
                print(f"{status}: {message}")
            elif choice == "11":
                installer = Path(__file__).resolve().parents[1] / "installer.sh"
                if not installer.is_file():
                    print("installer.sh tidak ditemukan di direktori proyek.")
                else:
                    subprocess.run(["bash", str(installer)], check=False)
            elif choice == "0":
                print("Selesai. Jaga agar pengujian tetap dalam scope berizin.")
                return
            else:
                print("Pilihan tidak dikenal.")
        except KeyboardInterrupt:
            print("\nDibatalkan.")
        except Exception as exc:
            get_logger().exception("Interactive action failed")
            print(paint(f"Error: {exc}", "red"))
        input("\nTekan Enter untuk melanjutkan...")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AX Nmap Toolkit - authorized security assessment for Termux")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="Tampilkan status perangkat dan dependensi")
    target_p = sub.add_parser("target", help="Kelola daftar target berizin")
    target_sub = target_p.add_subparsers(dest="target_action", required=True)
    add_p = target_sub.add_parser("add")
    add_p.add_argument("target")
    add_p.add_argument("--label", default="")
    add_p.add_argument("--i-have-authorization", action="store_true", required=True)
    list_p = target_sub.add_parser("list")
    remove_p = target_sub.add_parser("remove")
    remove_p.add_argument("target")
    remove_p.add_argument("--yes", action="store_true", required=True)
    scan_p = sub.add_parser("scan", help="Jalankan pemindaian ke target yang sudah didaftarkan")
    scan_p.add_argument("--target", required=True)
    scan_p.add_argument("--profile", choices=["quick", "standard", "comprehensive", "tcp", "udp", "service", "discovery", "custom"], default="standard")
    scan_p.add_argument("--ports")
    scan_p.add_argument("--no-nse", action="store_true")
    scan_p.add_argument("--os-detect", action="store_true")
    scan_p.add_argument("--yes", action="store_true", help="Konfirmasi menjalankan scan; wajib untuk semua CLI scan")
    proxy_p = sub.add_parser("proxy", help="Proxy utilities (tidak dipakai untuk Nmap)")
    proxy_sub = proxy_p.add_subparsers(dest="proxy_action", required=True)
    imp_p = proxy_sub.add_parser("import")
    imp_p.add_argument("file")
    proxy_sub.add_parser("check")
    proxy_sub.add_parser("list")
    proxy_sub.add_parser("pick")
    proxy_sub.add_parser("enable")
    proxy_sub.add_parser("disable")
    clean_p = proxy_sub.add_parser("clean")
    clean_p.add_argument("--yes", action="store_true", required=True)
    sub.add_parser("history")
    sub.add_parser("network")
    dns_p = sub.add_parser("dns")
    dns_p.add_argument("host")
    hdr_p = sub.add_parser("headers")
    hdr_p.add_argument("--target", required=True)
    hdr_p.add_argument("--port", type=int, default=443)
    hdr_p.add_argument("--scheme", choices=["http", "https"])
    ssl_p = sub.add_parser("ssl")
    ssl_p.add_argument("--target", required=True)
    ssl_p.add_argument("--port", type=int, default=443)
    sub.add_parser("update-check")
    config_p = sub.add_parser("config")
    config_p.add_argument("--set", nargs=2, metavar=("KEY", "VALUE"))
    return parser


def cli_main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    manager = TargetManager()
    try:
        if not args.command:
            interactive_menu()
        elif args.command == "status":
            show_status()
        elif args.command == "target":
            if args.target_action == "add":
                print("Target ditambahkan:", manager.add(args.target, args.label))
            elif args.target_action == "list":
                for item in manager.list_targets():
                    print(f"{item['target']} | {item.get('label')} | {item.get('added_at')}")
            elif args.target_action == "remove":
                print("Dihapus." if manager.remove(args.target) else "Tidak ditemukan.")
        elif args.command == "scan":
            if not args.yes:
                raise ValueError("Tambahkan --yes setelah memastikan target terdaftar dan Anda punya izin.")
            if args.profile == "comprehensive" and not args.yes:
                raise ValueError("Comprehensive scan perlu --yes.")
            run_scan(args.target, args.profile, args.ports, not args.no_nse, args.os_detect, allow_comprehensive=args.yes)
        elif args.command == "proxy":
            pm = ProxyManager()
            if args.proxy_action == "import":
                print(f"Diimpor: {pm.import_file(args.file)}")
            elif args.proxy_action == "check":
                for item in pm.check_all():
                    print(f"{item['status']} | {item['uri']} | {item.get('latency_ms')} ms | {item.get('detail')}")
            elif args.proxy_action == "list":
                for item in pm.list_proxies():
                    print(f"{item.get('status')} | {item.get('uri')} | {item.get('latency_ms')} ms")
            elif args.proxy_action == "pick":
                item = pm.choose_active()
                if item:
                    print(item["uri"])
                elif not pm.is_enabled():
                    print("Pemilihan proxy nonaktif. Jalankan: python main.py proxy enable")
                else:
                    print("Tidak ada proxy aktif.")
            elif args.proxy_action == "enable":
                pm.set_enabled(True)
                print("Proxy selection enabled (Nmap tetap tidak menggunakan proxy).")
            elif args.proxy_action == "disable":
                pm.set_enabled(False)
                print("Proxy selection disabled.")
            elif args.proxy_action == "clean":
                print(f"Dihapus: {pm.clear_inactive()}")
        elif args.command == "history":
            print(json.dumps(load_history(), indent=2, ensure_ascii=False))
        elif args.command == "network":
            print(json.dumps(network_information(), indent=2, ensure_ascii=False))
        elif args.command == "dns":
            print(json.dumps(dns_lookup(args.host), indent=2, ensure_ascii=False))
        elif args.command in {"headers", "ssl"}:
            clean = target_is_authorized(args.target, manager)
            if args.command == "headers":
                print(json.dumps(http_header_check(clean, args.port, args.scheme), indent=2, ensure_ascii=False))
            else:
                print(json.dumps(ssl_information(clean, args.port), indent=2, ensure_ascii=False))
        elif args.command == "update-check":
            print(check_update(ConfigManager().data.get("release_api_url", ""))[1])
        elif args.command == "config":
            config = ConfigManager()
            if args.set:
                config.set_value(args.set[0], args.set[1])
            print(json.dumps(config.data, indent=2, ensure_ascii=False))
        return 0
    except (ValueError, ValidationError, ScanError, OSError) as exc:
        print(paint(f"Error: {exc}", "red"), file=sys.stderr)
        get_logger().exception("CLI command failed")
        return 2
    except Exception as exc:
        print(paint(f"Unexpected error: {exc}", "red"), file=sys.stderr)
        get_logger().exception("Unexpected CLI failure")
        return 2
    except KeyboardInterrupt:
        print("\nDibatalkan.")
        return 130

