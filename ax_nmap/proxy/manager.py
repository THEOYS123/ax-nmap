from __future__ import annotations

import json
import random
import socket
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ax_nmap.core.config import ConfigManager
from ax_nmap.core.paths import PROXY_DIR, ensure_directories
from ax_nmap.core.validation import ValidationError, validate_proxy_uri


class ProxyManager:
    """Checks proxy reachability against a fixed benign HTTPS endpoint only."""
    CHECK_URL = "https://example.com/"

    def __init__(self) -> None:
        ensure_directories()
        PROXY_DIR.mkdir(parents=True, exist_ok=True)
        self.path = PROXY_DIR / "proxies.json"
        self.active_path = PROXY_DIR / "active.txt"
        self.inactive_path = PROXY_DIR / "inactive.txt"
        self.config = ConfigManager()

    def is_enabled(self) -> bool:
        return bool(self.config.data.get("proxy_enabled", False))

    def set_enabled(self, enabled: bool) -> None:
        self.config.data["proxy_enabled"] = bool(enabled)
        self.config.save()

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _save(self, records: list[dict[str, Any]]) -> None:
        self.path.write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        self.active_path.write_text("\n".join(x["uri"] for x in records if x.get("status") == "active") + ("\n" if any(x.get("status") == "active" for x in records) else ""), encoding="utf-8")
        self.inactive_path.write_text("\n".join(x["uri"] for x in records if x.get("status") != "active") + ("\n" if any(x.get("status") != "active" for x in records) else ""), encoding="utf-8")

    def import_file(self, file_path: str | Path) -> int:
        path = Path(file_path).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"File tidak ditemukan: {path}")
        if path.stat().st_size > 1_000_000:
            raise ValueError("File proxy terlalu besar; batas import 1 MB.")
        existing = {item.get("uri") for item in self._load()}
        added = 0
        records = self._load()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            try:
                uri = validate_proxy_uri(value)
            except ValidationError:
                continue
            if uri not in existing:
                records.append({"uri": uri, "status": "unchecked", "latency_ms": None, "checked_at": None, "detail": "Belum diperiksa"})
                existing.add(uri)
                added += 1
            if len(records) >= 1000:
                break
        self._save(records)
        return added

    def check_all(self, limit: int = 100, timeout: float = 8.0) -> list[dict[str, Any]]:
        records = self._load()
        checked: list[dict[str, Any]] = []
        for item in records[:max(1, min(limit, 100))]:
            uri = item["uri"]
            started = time.monotonic()
            ok, detail = self._check_one(uri, timeout)
            latency = round((time.monotonic() - started) * 1000, 1)
            item.update({
                "status": "active" if ok else "inactive",
                "latency_ms": latency if ok else None,
                "checked_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                "detail": detail,
            })
            checked.append(dict(item))
        self._save(records)
        return checked

    def _check_one(self, uri: str, timeout: float) -> tuple[bool, str]:
        parsed = urlsplit(uri)
        if parsed.scheme in {"http", "https"}:
            try:
                handler = urllib.request.ProxyHandler({"http": uri, "https": uri})
                opener = urllib.request.build_opener(handler)
                req = urllib.request.Request(self.CHECK_URL, headers={"User-Agent": "AX-NMAP-Toolkit-ProxyCheck/1.0"})
                with opener.open(req, timeout=timeout) as response:
                    return 200 <= response.status < 500, f"HTTP status {response.status} dari endpoint pemeriksaan"
            except Exception as exc:
                return False, str(exc)[:220]
        try:
            import socks  # Optional PySocks dependency
            sock = socks.socksocket()
            sock.set_proxy(socks.SOCKS5, parsed.hostname, parsed.port, rdns=True)
            sock.settimeout(timeout)
            sock.connect(("example.com", 443))
            sock.close()
            return True, "SOCKS5 tunnel TCP ke example.com:443 berhasil dibuka"
        except ImportError:
            return False, "SOCKS5 belum dapat diperiksa: pasang PySocks (python -m pip install PySocks)"
        except Exception as exc:
            try:
                sock.close()
            except Exception:
                pass
            return False, str(exc)[:220]

    def list_proxies(self) -> list[dict[str, Any]]:
        return self._load()

    def choose_active(self) -> dict[str, Any] | None:
        if not self.is_enabled():
            return None
        active = [item for item in self._load() if item.get("status") == "active"]
        return random.choice(active) if active else None

    def clear_inactive(self) -> int:
        records = self._load()
        kept = [item for item in records if item.get("status") == "active"]
        removed = len(records) - len(kept)
        self._save(kept)
        return removed
