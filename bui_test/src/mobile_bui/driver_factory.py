from __future__ import annotations

from typing import Any

from appium import webdriver
from appium.options.android import UiAutomator2Options


def chrome_capabilities(device: str = "emulator-5554") -> dict[str, Any]:
    """Return the verified Android Chrome capabilities.

    The disable-fre exclusion is required for Chrome's native context-menu
    actions to remain available. Do not replace it with --no-first-run.
    """
    return {
        "platformName": "Android",
        "browserName": "Chrome",
        "appium:automationName": "UiAutomator2",
        "appium:deviceName": device,
        "appium:udid": device,
        "appium:chromedriverAutodownload": True,
        "appium:newCommandTimeout": 120,
        "appium:adbExecTimeout": 60000,
        "goog:chromeOptions": {"excludeSwitches": ["disable-fre"]},
    }


def create_chrome_driver(appium_url: str, device: str = "emulator-5554"):
    options = UiAutomator2Options().load_capabilities(chrome_capabilities(device))
    return webdriver.Remote(appium_url, options=options)
