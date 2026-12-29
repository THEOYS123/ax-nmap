from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from ax_nmap.core.validation import normalize_target


def network_information() -> dict[str, Any]:
    hostname = socket.gethostname()
    addresses: set[str] = set()
    try:
        for item in socket.getaddrinfo(hostname, None):
            addresses.add(item[4][0])
    except OSError:
        pass
    gateway = "unavailable"
    try:
        with open("/proc/net/route", encoding="utf-8") as route_file:
            next(route_file, None)
            for line in route_file:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == "00000000":
                    gateway = socket.inet_ntoa(bytes.fromhex(fields[2])[::-1])
                    break
    except (OSError, ValueError):
        pass
    return {"hostname": hostname, "addresses": sorted(addresses), "default_gateway": gateway}


def dns_lookup(host: str) -> dict[str, Any]:
    clean = normalize_target(host)
    records: dict[str, Any] = {"target": clean, "addresses": [], "reverse": None}
    try:
        infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
        records["addresses"] = sorted({entry[4][0] for entry in infos})
    except socket.gaierror as exc:
        records["error"] = str(exc)
    if records["addresses"]:
        try:
            records["reverse"] = socket.gethostbyaddr(records["addresses"][0])[0]
        except (OSError, IndexError):
            pass
    return records


def http_header_check(host: str, port: int, scheme: str | None = None, timeout: float = 8.0) -> dict[str, Any]:
    clean = normalize_target(host)
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port tidak valid.")
    scheme = scheme or ("https" if port in (443, 8443) else "http")
    if scheme not in {"http", "https"}:
        raise ValueError("Skema harus http atau https.")
    url_host = f"[{clean}]" if ":" in clean else clean
    url = f"{scheme}://{url_host}:{int(port)}/"
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "AX-NMAP-Toolkit/1.0"})
    opener = urllib.request.build_opener(_NoRedirect())
    status = None
    headers = {}
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            headers = dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        status = exc.code
        headers = dict(exc.headers.items())
    except Exception as exc:
        return {"url": url, "error": str(exc), "checks": []}
    header_map = {key.lower(): value for key, value in headers.items()}
    recommended = {
        "strict-transport-security": ("LOW", "HSTS tidak terlihat; aktifkan pada situs HTTPS yang sepenuhnya mendukung TLS."),
        "content-security-policy": ("LOW", "CSP tidak terlihat; tentukan kebijakan konten untuk mengurangi risiko injeksi konten."),
        "x-content-type-options": ("INFO", "Pertimbangkan X-Content-Type-Options: nosniff."),
        "referrer-policy": ("INFO", "Pertimbangkan Referrer-Policy yang sesuai kebutuhan privasi."),
    }
    checks = []
    for header, (severity, advice) in recommended.items():
        checks.append({"header": header, "present": header in header_map, "severity": severity if header not in header_map else "INFO", "recommendation": advice})
    return {"url": url, "status": status, "headers": headers, "checks": checks}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def ssl_information(host: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    clean = normalize_target(host)
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port tidak valid.")
    context = ssl.create_default_context()
    try:
        with socket.create_connection((clean, int(port)), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=clean) as secured:
                cert = secured.getpeercert()
                return {
                    "host": clean, "port": int(port), "tls_version": secured.version(),
                    "cipher": secured.cipher(), "certificate_subject": cert.get("subject", []),
                    "certificate_issuer": cert.get("issuer", []),
                    "not_after": cert.get("notAfter"), "verified": True,
                }
    except Exception as exc:
        return {"host": clean, "port": int(port), "error": str(exc), "verified": False}
