"""Firefox Android session construction; Chrome capabilities are untouched."""
from __future__ import annotations

import os
import platform
from pathlib import Path

from appium import webdriver
from appium.options.common import AppiumOptions


def firefox_capabilities(device: str = "emulator-5554", *, bidi: bool = False) -> dict:
    capabilities = {
        # geckodriver matches the host OS even when androidPackage selects Fenix.
        # See Appium's Android guide (its example uses "mac").
        "platformName": {"Darwin": "Mac"}.get(platform.system(), platform.system()),
        "browserName": "firefox",
        "appium:automationName": "Gecko",
        "appium:verbosity": "trace",
        "moz:firefoxOptions": {
            "androidPackage": "org.mozilla.firefox",
            "androidDeviceSerial": device,
            # Mozilla geckodriver 0.37.1 release-note workaround for Fenix >=153.
            "androidIntentArguments": [
                "-a", "android.intent.action.VIEW", "-d", "about:blank",
                "--ez", "automationtest", "true",
            ],
        },
    }
    if bidi:
        capabilities["webSocketUrl"] = True
    executable = os.environ.get("BUI_TEST_GECKODRIVER_EXE")
    if executable:
        path = Path(executable).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"BUI_TEST_GECKODRIVER_EXE is not a file: {path}")
        capabilities["appium:geckodriverExecutable"] = str(path)
    return capabilities


def create_firefox_driver(appium_url: str, device: str = "emulator-5554", *, bidi: bool = False):
    return webdriver.Remote(
        appium_url, options=AppiumOptions().load_capabilities(firefox_capabilities(device, bidi=bidi))
    )
