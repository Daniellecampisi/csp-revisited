from __future__ import annotations

import subprocess
from pathlib import Path


def android_back(device: str, adb_path: Path | str, timeout: float = 10.0) -> str:
    subprocess.run(
        [str(adb_path), "-s", device, "shell", "input", "keyevent", "4"],
        check=True,
        timeout=timeout,
        capture_output=True,
        text=True,
    )
    return "adb shell input keyevent 4"
