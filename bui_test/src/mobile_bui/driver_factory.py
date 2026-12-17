from __future__ import annotations

from typing import Any

from appium import webdriver
from appium.options.android import UiAutomator2Options


def chrome_capabilities(device: str = "emulator-5554", *, attach_running: bool = False,
                        chromedriver_executable: str | None = None,
                        page_load_strategy: str | None = None) -> dict[str, Any]:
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
    if chromedriver_executable is not None:
        capabilities['appium:chromedriverExecutable'] = chromedriver_executable
        capabilities['appium:chromedriverAutodownload'] = False
    if page_load_strategy is not None:
        capabilities['pageLoadStrategy'] = page_load_strategy
    return capabilities


def create_chrome_driver(appium_url: str, device: str = "emulator-5554", *, attach_running: bool = False,
                         chromedriver_executable: str | None = None,
                         page_load_strategy: str | None = None):
    options = UiAutomator2Options().load_capabilities(chrome_capabilities(device, attach_running=attach_running,
        chromedriver_executable=chromedriver_executable, page_load_strategy=page_load_strategy))
    return webdriver.Remote(appium_url, options=options)
