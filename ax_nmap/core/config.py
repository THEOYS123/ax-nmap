from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .paths import CONFIG_DIR, ensure_directories

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 1,
    "release_api_url": "",
    "scan_timeout_seconds": 900,
    "comprehensive_timeout_seconds": 1800,
    "max_cidr_hosts": 16,
    "default_ports": "1-1024",
    "proxy_enabled": False,
    "nse_scripts": [
        "ssl-cert", "http-headers",
        "ssh2-enum-algos", "smb-protocols", "smb2-security-mode", "dns-recursion"
    ],
}


class ConfigManager:
    def __init__(self) -> None:
        ensure_directories()
        self.path = CONFIG_DIR / "config.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.data = self.load()

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            self.save(DEFAULT_CONFIG)
            return dict(DEFAULT_CONFIG)
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Config root must be object")
            merged = dict(DEFAULT_CONFIG)
            merged.update(data)
            return merged
        except (OSError, json.JSONDecodeError, ValueError):
            backup = self.path.with_suffix(".corrupt.json")
            try:
                self.path.replace(backup)
            except OSError:
                pass
            self.save(DEFAULT_CONFIG)
            return dict(DEFAULT_CONFIG)

    def save(self, data: dict[str, Any] | None = None) -> None:
        if data is not None:
            self.data = dict(data)
        self.path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def set_value(self, key: str, value: Any) -> None:
        allowed = {"release_api_url", "scan_timeout_seconds", "comprehensive_timeout_seconds", "default_ports"}
        if key not in allowed:
            raise ValueError("Pengaturan ini tidak dapat diubah melalui menu sederhana.")
        if key.endswith("timeout_seconds"):
            value = int(value)
            if not 30 <= value <= 7200:
                raise ValueError("Timeout harus 30–7200 detik.")
        elif key == "default_ports":
            from .validation import normalize_ports
            value = normalize_ports(str(value))
        elif key == "release_api_url":
            if value and not str(value).startswith("https://"):
                raise ValueError("URL update harus menggunakan HTTPS.")
            value = str(value).strip()
        self.data[key] = value
        self.save()
