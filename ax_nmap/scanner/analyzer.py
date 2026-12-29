from __future__ import annotations

from typing import Any
from datetime import datetime, timezone
import re

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _finding(severity: str, title: str, evidence: str, remediation: str, confidence: str = "Sedang") -> dict[str, str]:
    return {"severity": severity, "title": title, "evidence": evidence[:1200], "confidence": confidence, "remediation": remediation}


def analyze_scan(scan: dict[str, Any]) -> dict[str, Any]:
    """Heuristic configuration review; version strings alone never trigger a CVE claim."""
    findings: list[dict[str, str]] = []
    summary = {"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for host in scan.get("hosts", []):
        for port in host.get("ports", []):
            if port.get("state") != "open":
                continue
            service = port.get("service", {})
            name = str(service.get("name", "")).lower()
            product = str(service.get("product", ""))
            version = str(service.get("version", ""))
            label = f"{port.get('protocol', 'tcp')}/{port.get('port')} ({name or 'unknown'})"
            if name in {"telnet", "rlogin", "rsh"}:
                findings.append(_finding("HIGH", f"Layanan {name.upper()} terbuka", f"{label} menerima koneksi; protokol ini tidak menyediakan perlindungan enkripsi yang memadai.", "Nonaktifkan layanan bila tidak diperlukan. Ganti dengan SSH atau protokol terenkripsi dan batasi akses melalui firewall.", "Tinggi"))
            elif name == "ftp":
                findings.append(_finding("MEDIUM", "FTP tanpa enkripsi terdeteksi", f"{label} teridentifikasi sebagai FTP; autentikasi/data dapat tidak terenkripsi pada konfigurasi umum.", "Utamakan SFTP/FTPS, nonaktifkan login anonim, dan batasi akses jaringan."))
            elif name in {"http", "http-proxy"} and port.get("port") not in (443, 8443):
                findings.append(_finding("INFO", "Layanan HTTP terdeteksi", f"{label} memakai HTTP biasa. Ini bukan bukti kerentanan; pastikan informasi sensitif tidak dikirim tanpa TLS.", "Gunakan HTTPS untuk sesi login dan data sensitif; arahkan HTTP ke HTTPS bila sesuai."))
            elif name in {"ms-wbt-server", "rdp"}:
                findings.append(_finding("LOW", "Layanan RDP terpapar pada target", f"{label} ditemukan. Pemindaian ini tidak menguji autentikasi atau kelemahan RDP.", "Batasi RDP ke VPN atau jaringan administrasi, aktifkan NLA/MFA, dan terapkan firewall."))
            for script in port.get("scripts", []):
                sid = str(script.get("id", ""))
                output = str(script.get("output", ""))
                low = output.lower()
                if sid in {"smb-protocols", "smb2-security-mode"} and ("smbv1" in low or "smb 1.0" in low or "nt lm 0.12" in low):
                    findings.append(_finding("HIGH", "SMBv1 terindikasi aktif", f"{label}; keluaran {sid} memuat indikator SMBv1: {output[:700]}", "Nonaktifkan SMBv1, gunakan SMB2/SMB3, dan batasi port SMB ke jaringan tepercaya.", "Tinggi"))
                elif sid == "dns-recursion" and ("recursion appears to be enabled" in low or "recursion enabled" in low):
                    findings.append(_finding("MEDIUM", "DNS recursion tampak aktif", f"{label}; skrip {sid} melaporkan recursion aktif. Dampak bergantung pada ACL dan apakah resolver dapat diakses publik.", "Batasi recursion untuk klien tepercaya; jangan operasikan open resolver publik tanpa kontrol akses.", "Sedang"))
                elif sid == "ssl-cert":
                    expiry_match = re.search(r"Not valid after:\s*([0-9T:\-]+)", output, re.IGNORECASE)
                    if expiry_match:
                        try:
                            expiry = datetime.fromisoformat(expiry_match.group(1)).replace(tzinfo=timezone.utc)
                            remaining_days = (expiry - datetime.now(timezone.utc)).total_seconds() / 86400
                            if remaining_days < 0:
                                findings.append(_finding("HIGH", "Sertifikat TLS sudah kedaluwarsa", f"{label}; sertifikat tidak berlaku setelah {expiry_match.group(1)}.", "Perbarui sertifikat melalui CA resmi dan pastikan renewal otomatis berjalan.", "Tinggi"))
                            elif remaining_days <= 30:
                                findings.append(_finding("LOW", "Sertifikat TLS segera kedaluwarsa", f"{label}; sertifikat tidak berlaku setelah {expiry_match.group(1)}.", "Jadwalkan pembaruan sertifikat sebelum masa berlaku berakhir.", "Tinggi"))
                        except ValueError:
                            pass
                elif sid == "ssh2-enum-algos":
                    weak = [token for token in ("diffie-hellman-group1-sha1", "ssh-rsa", "hmac-sha1", "3des-cbc", "aes128-cbc") if token in low]
                    if weak:
                        findings.append(_finding("LOW", "Algoritma SSH lama terdaftar", f"{label}; ditemukan nama algoritma yang perlu ditinjau: {', '.join(weak)}.", "Nonaktifkan algoritma usang sesuai kompatibilitas klien; gunakan algoritma SSH modern.", "Sedang"))
            # Version banners are evidence only, not vulnerability proof.
            if product or version:
                findings.append(_finding("INFO", "Banner layanan tercatat", f"{label}; banner: {(product + ' ' + version).strip() or 'tidak tersedia'}. Nomor versi saja tidak cukup untuk menyimpulkan kerentanan.", "Cocokkan versi dengan inventaris vendor dan advisory resmi sebelum menetapkan status rentan.", "Tinggi"))
        # Some NSE checks (notably SMB protocol enumeration) are host-rule scripts.
        host_label = ", ".join(item.get("address", "") for item in host.get("addresses", [])) or "host"
        for script in host.get("scripts", []):
            sid = str(script.get("id", ""))
            output = str(script.get("output", ""))
            low = output.lower()
            if sid == "smb-protocols" and ("smbv1" in low or "nt lm 0.12" in low):
                findings.append(_finding("HIGH", "SMBv1 terindikasi aktif", f"{host_label}; keluaran {sid}: {output[:700]}", "Nonaktifkan SMBv1, gunakan SMB2/SMB3, dan batasi port SMB ke jaringan tepercaya.", "Tinggi"))
            elif sid == "smb2-security-mode" and "not required" in low:
                findings.append(_finding("MEDIUM", "SMB signing tidak diwajibkan", f"{host_label}; keluaran {sid}: {output[:700]}", "Wajibkan SMB signing pada server dan klien yang mendukung; uji kompatibilitas sebelum penerapan.", "Sedang"))
    # Deduplicate repeated informational banners by title/evidence.
    unique: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in findings:
        key = (item["title"], item["evidence"])
        if key not in seen:
            unique.append(item)
            seen.add(key)
        summary[item["severity"]] = summary.get(item["severity"], 0) + 1
    max_severity = max(unique, key=lambda f: SEVERITY_ORDER[f["severity"]])["severity"] if unique else "INFO"
    return {"findings": unique, "severity_counts": summary, "overall": max_severity}
