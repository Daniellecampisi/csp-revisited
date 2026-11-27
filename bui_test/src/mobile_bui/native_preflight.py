"""Native-only Chrome preflight. Never launches Chrome or taps settings."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import traceback
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parents[2] / 'results' / 'native_preflight'
ONBOARDING_IDS = ("fre_", "first_run", "signin_fre", "search_engine_choice")
ONBOARDING_TERMS = ("welcome to chrome", "accept & continue", "accept and continue",
                    "use without an account", "choose your search engine",
                    "make chrome your default", "turn on sync", "sign in to chrome")


def classify_ui(xml: str, foreground: str, pid: str) -> tuple[str, list[str]]:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return "CHROME_UI_UNKNOWN", ["Invalid native XML"]
    if not pid.strip():
        return "CHROME_NOT_RUNNING", ["Chrome PID absent"]
    if "com.android.chrome" not in foreground:
        return "CHROME_UI_UNKNOWN", ["Chrome is not foreground"]
    native = []

    def visit(node, hidden=False, web=False):
        a = node.attrib
        hidden = hidden or a.get("displayed") == "false" or a.get("visible-to-user") == "false"
        bounds = re.findall(r"-?\d+", a.get("bounds", ""))
        if len(bounds) == 4:
            x1, y1, x2, y2 = map(int, bounds)
            hidden = hidden or x2 <= x1 or y2 <= y1
        web = web or a.get("class") == "android.webkit.WebView"
        if not hidden and not web and a.get("package") == "com.android.chrome":
            native.append(a)
        for child in node:
            visit(child, hidden, web)

    visit(root)
    ids = [a.get("resource-id", "").removeprefix("com.android.chrome:id/") for a in native]
    hits = [name for name in ids if any(term in name for term in ONBOARDING_IDS)]
    # Ignore website text: only native, identified Chrome UI widgets count.
    hits += [a.get("text", "") for a in native
             if a.get("resource-id", "").startswith("com.android.chrome:id/")
             and any(term in (a.get("text", "") + " " + a.get("content-desc", "")).lower()
                     for term in ONBOARDING_TERMS)]
    if hits:
        return "CHROME_ONBOARDING_VISIBLE", [f"Visible native onboarding signal: {hit}" for hit in hits]
    ready = [name for name in ids if name in {"url_bar", "location_bar"}]
    if ready:
        return "CHROME_READY", [f"Visible native omnibox: {name}" for name in ready]
    ntp = {"ntp_content", "search_box_text", "tab_switcher_button", "menu_button"}
    if ntp.issubset(ids):
        return "CHROME_READY", ["Visible native new-tab content, search box, tab switcher, and browser menu"]
    return "CHROME_UI_UNKNOWN", ["No recognized visible native browser controls or onboarding UI"]


def adb(device: str, *args: str) -> str:
    r = subprocess.run(["adb", "-s", device, *args], capture_output=True, text=True, timeout=25)
    if r.returncode and not (args[:2] == ("shell", "pidof") and r.returncode == 1):
        raise RuntimeError(f"adb {args}: {r.returncode}: {r.stderr}")
    return r.stdout.strip()


def foreground(device):
    # API 35 omits global mCurrentFocus from the "windows" subsection.
    raw = adb(device, "shell", "dumpsys", "window")
    # Current focus only: do not match a historical/background activity record.
    return "\n".join(line.strip() for line in raw.splitlines() if "mCurrentFocus=" in line)


def run(device: str, appium_url: str, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=False)
    evidence = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), "device": device,
                "appium_url": appium_url, "artifacts": [], "session_kind": "native UiAutomator2"}
    driver = None
    try:
        evidence["foreground_before"] = foreground(device)
        evidence["android_release"] = adb(device, "shell", "getprop", "ro.build.version.release")
        evidence["android_api"] = adb(device, "shell", "getprop", "ro.build.version.sdk")
        package = adb(device, "shell", "dumpsys", "package", "com.android.chrome")
        match = re.search(r"\bversionName=([^\s]+)", package)
        evidence["chrome_version"] = match.group(1) if match else "unknown"
        from appium import webdriver
        from appium.options.android import UiAutomator2Options
        caps = {"platformName": "Android", "appium:automationName": "UiAutomator2",
                "appium:deviceName": device, "appium:udid": device, "appium:noReset": True,
                "appium:autoLaunch": False, "appium:newCommandTimeout": 60, "appium:adbExecTimeout": 60000}
        evidence["capabilities_requested"] = caps
        driver = webdriver.Remote(appium_url, options=UiAutomator2Options().load_capabilities(caps))
        evidence["session_id"] = driver.session_id
        xml = driver.page_source
        (output / "native_hierarchy.xml").write_text(xml, encoding="utf-8")
        evidence["artifacts"].append("native_hierarchy.xml")
        if not driver.save_screenshot(str(output / "screen.png")):
            raise RuntimeError("Screenshot was not saved")
        evidence["artifacts"].append("screen.png")
        evidence["foreground"] = foreground(device)
        evidence["chrome_pid"] = adb(device, "shell", "pidof", "com.android.chrome")
        evidence["state"], evidence["reasons"] = classify_ui(xml, evidence["foreground"], evidence["chrome_pid"])
        if evidence["foreground_before"] != evidence["foreground"]:
            evidence["state"] = "CHROME_UI_UNKNOWN"
            evidence["reasons"].append("Foreground changed during capture; rerun preflight")
    except Exception as error:
        evidence["state"] = "PREFLIGHT_AUTOMATION_ERROR"
        evidence["error"] = f"{type(error).__name__}: {error}"
        (output / "preflight_error.txt").write_text(traceback.format_exc(), encoding="utf-8")
    finally:
        if driver:
            try:
                driver.quit()
            except Exception as error:
                evidence["quit_error"] = str(error)
        (output / "preflight.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    return evidence


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--device", default="emulator-5554")
    p.add_argument("--appium-url", default="http://127.0.0.1:4723")
    p.add_argument("--output", type=Path, default=HERE / "artifacts" / datetime.now(timezone.utc).strftime("preflight_%Y%m%dT%H%M%S%fZ"))
    a = p.parse_args()
    r = run(a.device, a.appium_url, a.output)
    print(json.dumps(r, indent=2))
    return 0 if r["state"] == "CHROME_READY" else 2


if __name__ == "__main__":
    sys.exit(main())
