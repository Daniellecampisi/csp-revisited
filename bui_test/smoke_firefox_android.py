"""One Firefox Android content smoke; no CSP verdict or native-action claim.

Run from the repository root: ./4900/Scripts/python.exe -B bui_test/smoke_firefox_android.py
The existing Appium and mobile_bui.cli serve services must be running.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
from datetime import datetime, timezone
import importlib.metadata
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import traceback
import urllib.request
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from mobile_bui.config import PROJECT_ROOT, LabConfig
from mobile_bui.firefox_driver import create_firefox_driver, firefox_capabilities


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, default=str) + "\n", encoding="utf-8")


def command(*args):
    print("COMMAND " + subprocess.list2cmdline(args), flush=True)
    proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
    return {"command": list(args), "returncode": proc.returncode,
            "stdout": proc.stdout, "stderr": proc.stderr}


def environment(config):
    result = {"python": sys.version, "device": config.device,
              "dependencies": {name: importlib.metadata.version(name) for name in
                               ("Appium-Python-Client", "selenium", "flask")}}
    commands = {
        "appium": ("appium.cmd", "--version"),
        "drivers": ("appium.cmd", "driver", "list", "--installed", "--json"),
        "android_release": ("adb", "-s", config.device, "shell", "getprop", "ro.build.version.release"),
        "android_api": ("adb", "-s", config.device, "shell", "getprop", "ro.build.version.sdk"),
        "abi": ("adb", "-s", config.device, "shell", "getprop", "ro.product.cpu.abi"),
        "firefox_package": ("adb", "-s", config.device, "shell", "dumpsys", "package", "org.mozilla.firefox"),
    }
    for key, args in commands.items():
        result[key] = command(*args)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", default=None)
    args = parser.parse_args(argv)
    config = LabConfig.load()
    if args.device:
        config = replace(config, device=args.device)
    bundle = PROJECT_ROOT / "results" / "firefox" / ("smoke_" + str(uuid.uuid4()))
    bundle.mkdir(parents=True, exist_ok=False)
    record = {"timestamp_utc": datetime.now(timezone.utc).isoformat(),
              "tested_browser": "Android Firefox", "status": "RUNNING",
              "session_created": False,
              "artifact_bundle": str(bundle), "appium_url": config.appium_url,
              "test_url": config.emulator_base_url + "/smoke/target",
              "server_port": config.server_port,
              "requested_capabilities": firefox_capabilities(config.device),
              "onboarding_workaround": "Mozilla geckodriver 0.37.1 release notes; automationtest intent"}
    print("ARTIFACTS " + str(bundle), flush=True)
    driver = None
    phase = "environment"
    try:
        record["environment"] = environment(config)
        executable = record["requested_capabilities"].get("appium:geckodriverExecutable")
        if executable:
            record["environment"]["selected_geckodriver"] = {
                "path": executable,
                "sha256": hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
                "version": command(executable, "--version"),
            }
        dump(bundle / "result.json", record)
        phase = "service_preflight"
        for name, url in (("appium_status", config.appium_url + "/status"),
                          ("test_server_health", config.host_base_url + "/health")):
            with urllib.request.urlopen(url, timeout=5) as response:
                record[name] = json.load(response)
        phase = "session_creation"
        driver = create_firefox_driver(config.appium_url, config.device)
        record["session_created"] = True
        driver.set_page_load_timeout(30)
        record["session_id"] = driver.session_id
        record["capabilities"] = driver.capabilities
        record["browser_version"] = driver.capabilities.get("browserVersion")
        phase = "about_blank"
        driver.get("about:blank")
        record["about_blank"] = driver.current_url
        assert record["about_blank"] == "about:blank"
        phase = "javascript"
        record["javascript_result"] = driver.execute_script("return 6 * 7")
        assert record["javascript_result"] == 42
        phase = "local_page"
        driver.get(record["test_url"])
        record["document"] = driver.execute_script(
            "return {url:location.href,ready:document.readyState,title:document.title,"
            "text:document.body.innerText,userAgent:navigator.userAgent}"
        )
        assert record["document"]["url"] == record["test_url"]
        assert record["document"]["text"].strip() == "SMOKE_TARGET_OK"
        assert record["document"]["ready"] == "complete"
        # Appium Gecko 3.0.18 may return requested rather than negotiated caps.
        # Keep that raw response, and label the independent UA version source.
        if not record["browser_version"]:
            version = re.search(r"Firefox/([\d.]+)", record["document"]["userAgent"])
            record["browser_version"] = version.group(1) if version else None
            record["browser_version_source"] = "navigator.userAgent"
        (bundle / "local_page.html").write_text(driver.page_source, encoding="utf-8")
        assert driver.save_screenshot(str(bundle / "local_page.png"))
        record["firefox_process"] = command("adb", "-s", config.device, "shell", "pidof", "org.mozilla.firefox")
        record["foreground"] = command("adb", "-s", config.device, "shell", "dumpsys", "window")
        assert record["firefox_process"]["stdout"].strip()
        focus = [line for line in record["foreground"]["stdout"].splitlines() if "mCurrentFocus=" in line]
        assert any("org.mozilla.firefox" in line for line in focus), focus
        record["status"] = "PASS"
    except Exception as error:
        record.update(status="ERROR", failure_stage=phase, error=str(error), traceback=traceback.format_exc())
        for name, args in {
            "failure_process": ("shell", "pidof", "org.mozilla.firefox"),
            "failure_foreground": ("shell", "dumpsys", "window"),
            "failure_logcat": ("logcat", "-d", "-t", "2000", "-v", "threadtime"),
        }.items():
            try:
                diagnostic = command("adb", "-s", config.device, *args)
                dump(bundle / (name + ".json"), diagnostic)
            except Exception as diagnostic_error:
                record[name + "_error"] = str(diagnostic_error)
    finally:
        if driver:
            try:
                driver.quit()
                record["session_closed"] = True
            except Exception as error:
                record.update(session_closed=False, cleanup_error=str(error), status="ERROR")
        dump(bundle / "result.json", record)
    print(json.dumps({key: record[key] for key in ("status", "artifact_bundle")}), flush=True)
    if "error" in record:
        print(record["error"], flush=True)
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
