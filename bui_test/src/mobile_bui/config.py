from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "lab_config.json"


@dataclass(frozen=True)
class LabConfig:
    appium_url: str = "http://127.0.0.1:4723"
    device: str = "emulator-5554"
    server_host: str = "0.0.0.0"
    server_port: int = 8765
    emulator_host: str = "10.0.2.2"
    allow_new_tab_group_fallback: bool = False
    long_press_duration_ms: int = 1500

    @property
    def emulator_base_url(self) -> str:
        return f"http://{self.emulator_host}:{self.server_port}"

    @property
    def host_base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"

    @classmethod
    def load(cls, path: Path | str = DEFAULT_CONFIG_PATH) -> "LabConfig":
        config_path = Path(path)
        if not config_path.exists():
            return cls()
        raw: dict[str, Any] = json.loads(config_path.read_text(encoding="utf-8"))
        return cls(**raw)
