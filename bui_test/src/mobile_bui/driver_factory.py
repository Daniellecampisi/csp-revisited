from __future__ import annotations

from typing import Any

from appium import webdriver
from appium.options.android import UiAutomator2Options


def chrome_capabilities(device: str = "emulator-5554", *, attach_running: bool = False) -> dict[str, Any]:
    """Return the verified Android Chrome capabilities.

    The disable-fre exclusion is required for Chrome's native context-menu
    actions to remain available. Do not replace it with --no-first-run.
    """
    capabilities = {
        "platformName": "Android",
        "browserName": "Chrome",
        "appium:automationName": "UiAutomator2",
        "appium:deviceName": device,
        "appium:udid": device,
        "appium:chromedriverAutodownload": True,
        "appium:newCommandTimeout": 120,
        "appium:adbExecTimeout": 60000,
        "appium:noReset": True,
        "goog:chromeOptions": {"excludeSwitches": ["disable-fre"]},
    }
    if attach_running:
        capabilities["appium:chromeUseRunningApp"] = True
    return capabilities


def create_chrome_driver(appium_url: str, device: str = "emulator-5554", *, attach_running: bool = False):
    options = UiAutomator2Options().load_capabilities(chrome_capabilities(device, attach_running=attach_running))
    return webdriver.Remote(appium_url, options=options)
