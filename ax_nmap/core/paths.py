from __future__ import annotations

import os
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
DATA_HOME = Path(os.environ.get("AX_NMAP_HOME", Path.home() / ".ax-nmap-toolkit")).expanduser()
CONFIG_DIR = DATA_HOME / "config"
REPORTS_DIR = DATA_HOME / "reports"
SCANS_DIR = DATA_HOME / "scans"
HISTORY_DIR = DATA_HOME / "history"
LOGS_DIR = DATA_HOME / "logs"
PROXY_DIR = DATA_HOME / "proxy"


def ensure_directories() -> None:
    for path in (DATA_HOME, CONFIG_DIR, REPORTS_DIR, SCANS_DIR, HISTORY_DIR, LOGS_DIR, PROXY_DIR):
        path.mkdir(parents=True, exist_ok=True)
