"""Read-only Android evidence collected when Chrome session creation fails."""

from __future__ import annotations

import json
import re
import subprocess
import traceback
from datetime import datetime, timezone
from pathlib import Path

from .config import PROJECT_ROOT


DEFAULT_ROOT = PROJECT_ROOT / "results" / "startup_diagnostics"
_RELEVANT_LOG = re.compile(
    r"chrome|chromium|systemui|androidruntime|fatal exception|firstRunActivity|"
    r"am_crash|crash_dump|tombstoned|ActivityTaskManager|WindowManager|\bFATAL\b",
    re.IGNORECASE,
)
_FOREGROUND = re.compile(r"topResumedActivity|mResumedActivity|mCurrentFocus|mFocusedApp")


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)


def _adb(device: str, *args: str, timeout: int = 15) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["adb", "-s", device, *args],
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def capture_startup_failure(
    device: str,
    run_id: str,
    error: Exception,
    *,
    case_id: str = "smoke",
    trial: int = 1,
    root: Path = DEFAULT_ROOT,
) -> Path:
    """Save best-effort evidence without creating a session or changing device state."""
    timestamp = datetime.now(timezone.utc)
    bundle = root / f"{timestamp:%Y%m%dT%H%M%S%fZ}_{_safe_name(run_id)}_{_safe_name(case_id)}_trial{trial}"
    bundle.mkdir(parents=True, exist_ok=False)
    (bundle / "appium_chromedriver_error.txt").write_text(
        "".join(traceback.format_exception(error)), encoding="utf-8"
    )
    captures: dict[str, dict[str, object]] = {}
    manifest: dict[str, object] = {
        "timestamp_utc": timestamp.isoformat(),
        "run_id": run_id,
        "case_id": case_id,
        "trial": trial,
        "device": device,
        "captures": captures,
    }

    def collect(name: str, args: tuple[str, ...], filename: str, *, timeout: int = 15) -> bytes:
        try:
            completed = _adb(device, *args, timeout=timeout)
            captures[name] = {"command": ["adb", "-s", device, *args], "returncode": completed.returncode}
            if completed.stderr:
                captures[name]["stderr"] = completed.stderr.decode("utf-8", errors="replace")
            if completed.stdout:
                (bundle / filename).write_bytes(completed.stdout)
                captures[name]["file"] = filename
            return completed.stdout if completed.returncode == 0 else b""
        except (OSError, subprocess.TimeoutExpired) as capture_error:
            captures[name] = {"command": ["adb", "-s", device, *args], "error": str(capture_error)}
            return b""

    activity = collect("activity", ("shell", "dumpsys", "activity", "activities"), "activity_dump.txt")
    focus = collect("window", ("shell", "dumpsys", "window", "windows"), "window_dump.txt")
    foreground_lines = [
        line for line in (activity + b"\n" + focus).decode("utf-8", errors="replace").splitlines()
        if _FOREGROUND.search(line)
    ]
    (bundle / "foreground_activity.txt").write_text(
        "\n".join(foreground_lines) + "\n" if foreground_lines else "Foreground activity unavailable; see capture status in manifest.json.\n",
        encoding="utf-8",
    )
    pid = collect("chrome_pid", ("shell", "pidof", "com.android.chrome"), "chrome_pid.txt")
    if not pid:
        (bundle / "chrome_pid.txt").write_text("Chrome PID unavailable or process absent.\n", encoding="utf-8")

    screenshot = collect("screenshot", ("exec-out", "screencap", "-p"), "screen.png")
    if screenshot and not screenshot.startswith(b"\x89PNG\r\n\x1a\n"):
        (bundle / "screen.png").rename(bundle / "screen_capture_output.bin")
        captures["screenshot"]["error"] = "ADB output was not a PNG"

    hierarchy = collect("hierarchy", ("exec-out", "uiautomator", "dump", "/dev/tty"), "hierarchy_output.txt", timeout=30)
    xml_start = hierarchy.find(b"<?xml")
    if xml_start < 0:
        xml_start = hierarchy.find(b"<hierarchy")
    if xml_start >= 0:
        xml_end = hierarchy.find(b"</hierarchy>", xml_start)
        if xml_end >= 0:
            (bundle / "native_hierarchy.xml").write_bytes(hierarchy[xml_start:xml_end + len(b"</hierarchy>")])
            captures["hierarchy"]["xml_file"] = "native_hierarchy.xml"
        else:
            captures["hierarchy"]["note"] = "Incomplete XML in UiAutomator output"
    else:
        captures["hierarchy"]["note"] = "No XML found in UiAutomator output"

    logcat = collect(
        "logcat", ("logcat", "-d", "-b", "main", "-b", "system", "-b", "crash", "-t", "1500", "-v", "threadtime"),
        "logcat_recent.txt", timeout=30,
    )
    relevant = [line for line in logcat.decode("utf-8", errors="replace").splitlines() if _RELEVANT_LOG.search(line)]
    (bundle / "logcat_relevant.txt").write_text("\n".join(relevant) + ("\n" if relevant else ""), encoding="utf-8")
    captures["logcat"]["relevant_line_count"] = len(relevant)

    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return bundle
