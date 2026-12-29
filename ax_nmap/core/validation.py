from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\.?$")


class ValidationError(ValueError):
    pass


def normalize_target(value: str, max_hosts: int = 16) -> str:
    """Accept one IP, a small CIDR (<=16 addresses), or one DNS hostname."""
    target = (value or "").strip()
    if not target or any(ch.isspace() for ch in target) or any(ch in target for ch in "\\;|`$<>\n\r\t") or target.count("/") > 1:
        raise ValidationError("Target kosong atau mengandung karakter yang tidak diizinkan.")
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)
            if network.num_addresses > max_hosts:
                raise ValidationError(f"CIDR terlalu besar. Batas maksimal {max_hosts} alamat per target.")
            return str(network)
        return str(ipaddress.ip_address(target))
    except ValueError:
        if "/" in target:
            raise ValidationError("Format IP/CIDR tidak valid.")
        domain = target.rstrip(".")
        if not DOMAIN_RE.fullmatch(domain) or "." not in domain:
            raise ValidationError("Masukkan satu IP, CIDR kecil, atau hostname FQDN yang valid.")
        return domain.lower()


def normalize_ports(value: str, max_ports: int = 2048) -> str:
    """Validate an Nmap port expression and return a canonical comma list."""
    raw = (value or "").strip()
    if not raw or not re.fullmatch(r"[0-9,\-]+", raw):
        raise ValidationError("Port harus berupa angka, koma, atau rentang (contoh: 22,80,443,8000-8010).")
    found: set[int] = set()
    for part in raw.split(","):
        if not part:
            raise ValidationError("Format daftar port tidak valid.")
        if "-" in part:
            if part.count("-") != 1:
                raise ValidationError("Rentang port tidak valid.")
            start_s, end_s = part.split("-", 1)
            if not start_s or not end_s:
                raise ValidationError("Rentang port tidak lengkap.")
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValidationError("Awal rentang port harus lebih kecil atau sama dengan akhir.")
            if end - start + 1 > max_ports:
                raise ValidationError(f"Maksimal {max_ports} port per pemindaian kustom.")
            found.update(range(start, end + 1))
        else:
            found.add(int(part))
        if any(p < 1 or p > 65535 for p in found):
            raise ValidationError("Nomor port harus berada pada rentang 1–65535.")
        if len(found) > max_ports:
            raise ValidationError(f"Maksimal {max_ports} port per pemindaian kustom.")
    return ",".join(str(p) for p in sorted(found))


def validate_proxy_uri(value: str) -> str:
    raw = (value or "").strip()
    try:
        parsed = urlsplit(raw)
        hostname = parsed.hostname
        proxy_port = parsed.port
    except ValueError as exc:
        raise ValidationError("Format URL atau port proxy tidak valid.") from exc
    if parsed.scheme.lower() not in {"http", "https", "socks5", "socks5h"}:
        raise ValidationError("Skema proxy yang didukung: http, https, socks5, socks5h.")
    if not hostname or not proxy_port or not (1 <= proxy_port <= 65535):
        raise ValidationError("Proxy harus memiliki hostname dan port yang valid.")
    if parsed.username or parsed.password:
        raise ValidationError("Proxy dengan kredensial di URL tidak disimpan oleh toolkit ini.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValidationError("URL proxy tidak boleh berisi path, query, atau fragment.")
    proxy_host = f"[{hostname}]" if ":" in hostname else hostname
    return f"{parsed.scheme.lower()}://{proxy_host}:{proxy_port}"
