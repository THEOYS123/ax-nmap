from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .paths import CONFIG_DIR, ensure_directories
from .validation import normalize_target


class TargetManager:
    def __init__(self) -> None:
        ensure_directories()
        self.path = CONFIG_DIR / "targets.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def list_targets(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def add(self, target: str, label: str = "") -> dict[str, Any]:
        clean = normalize_target(target)
        records = self.list_targets()
        if any(item.get("target") == clean for item in records):
            raise ValueError("Target sudah terdaftar.")
        entry = {"target": clean, "label": (label or clean)[:80], "added_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")}
        records.append(entry)
        self._save(records)
        return entry

    def remove(self, target: str) -> bool:
        clean = normalize_target(target)
        records = self.list_targets()
        new_records = [item for item in records if item.get("target") != clean]
        if len(new_records) == len(records):
            return False
        self._save(new_records)
        return True

    def is_authorized(self, target: str) -> bool:
        clean = normalize_target(target)
        return any(item.get("target") == clean for item in self.list_targets())

    def _save(self, records: list[dict[str, Any]]) -> None:
        self.path.write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
