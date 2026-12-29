from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from ax_nmap.core.paths import REPORTS_DIR, ensure_directories


def _summary_lines(result: dict[str, Any]) -> list[str]:
    scan = result.get("scan", {})
    hosts = scan.get("hosts", [])
    lines = [
        "AX NMAP TOOLKIT - NETWORK SECURITY ASSESSMENT",
        "=" * 54,
        f"Scan ID       : {result.get('scan_id', '-')}",
        f"Target        : {result.get('target', '-')}",
        f"Waktu         : {result.get('created_at', '-')}",
        f"Profil        : {result.get('profile', '-')}",
        f"Durasi        : {result.get('elapsed_seconds', 0)} detik",
        f"Versi Nmap    : {result.get('nmap_version', '-')}",
        "",
        f"Host terdata  : {len(hosts)}",
    ]
    for index, host in enumerate(hosts, 1):
        addresses = ", ".join(x.get("address", "") for x in host.get("addresses", [])) or "unknown"
        lines += [f"\nHOST {index}: {addresses} [{host.get('status', 'unknown')}]"]
        if host.get("hostnames"):
            lines.append("Hostname: " + ", ".join(host["hostnames"]))
        if host.get("os_matches"):
            lines.append("OS guess: " + "; ".join(f"{x.get('name')} ({x.get('accuracy')}%)" for x in host["os_matches"]))
        state_counts = host.get("port_state_counts", {})
        if state_counts:
            lines.append("Ringkasan status port: " + ", ".join(f"{state}={count}" for state, count in sorted(state_counts.items())))
        ports = host.get("ports", [])
        if not ports:
            lines.append("Port: tidak ada data port pada profil ini.")
        for port in ports:
            service = port.get("service", {})
            banner = " ".join(str(service.get(k, "")) for k in ("product", "version") if service.get(k)).strip()
            lines.append(f"  {port.get('protocol')}/{port.get('port')} {port.get('state')} - {service.get('name', 'unknown')} {banner}".rstrip())
            for script in port.get("scripts", []):
                lines.append(f"    NSE {script.get('id')}: {script.get('output', '')[:500]}")
    for extra in result.get("additional_checks", []):
        lines += [f"\nPEMERIKSAAN TAMBAHAN: {extra.get('type', 'unknown').upper()}"]
        if extra.get("type") == "http_headers":
            lines.append(f"URL: {extra.get('url')} | HTTP status: {extra.get('status', extra.get('error', 'unknown'))}")
            for item in extra.get("checks", []):
                lines.append(f"  {item.get('header')}: {'present' if item.get('present') else 'missing'}")
        else:
            lines.append(json.dumps(extra, ensure_ascii=False, default=str))
    analysis = result.get("analysis", {})
    lines += ["\nANALISIS KEAMANAN", "-" * 20, f"Risiko tertinggi: {analysis.get('overall', 'INFO')}"]
    for level, count in analysis.get("severity_counts", {}).items():
        lines.append(f"{level}: {count}")
    if not analysis.get("findings"):
        lines.append("Tidak ada indikator konfigurasi yang cocok dengan aturan analisis sederhana.")
    for finding in analysis.get("findings", []):
        lines += [
            f"\n[{finding.get('severity')}] {finding.get('title')}",
            f"Bukti       : {finding.get('evidence')}",
            f"Keyakinan   : {finding.get('confidence')}",
            f"Mitigasi    : {finding.get('remediation')}",
        ]
    lines += ["\nCATATAN", "- Hasil ini adalah indikator konfigurasi, bukan bukti eksploitasi.", "- Banner versi saja tidak digunakan untuk menyatakan suatu layanan rentan.", "- Verifikasi temuan pada dokumentasi vendor dan konfigurasi aktual."]
    return lines


def generate_reports(result: dict[str, Any]) -> dict[str, str]:
    ensure_directories()
    scan_id = str(result.get("scan_id", "scan"))
    json_path = REPORTS_DIR / f"{scan_id}.json"
    txt_path = REPORTS_DIR / f"{scan_id}.txt"
    html_path = REPORTS_DIR / f"{scan_id}.html"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = _summary_lines(result)
    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    safe_lines = "\n".join(html.escape(line) for line in lines)
    html_doc = """<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AX Nmap Report</title><style>
body{margin:0;background:#0b1220;color:#dbeafe;font:14px/1.6 system-ui,sans-serif;padding:24px}
main{max-width:1000px;margin:auto;background:#111c2e;padding:24px;border:1px solid #26364d;border-radius:14px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.65 ui-monospace,monospace}
h1{color:#67e8f9}
</style></head><body><main><h1>AX Nmap Toolkit Report</h1><pre>""" + safe_lines + """</pre></main></body></html>"""
    html_path.write_text(html_doc, encoding="utf-8")
    return {"json": str(json_path), "txt": str(txt_path), "html": str(html_path)}
