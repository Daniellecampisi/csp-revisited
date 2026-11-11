from __future__ import annotations

from selenium.webdriver.support.ui import WebDriverWait


def chromium_context(driver, timeout: float = 20.0) -> str:
    def find_context(current_driver):
        return next((name for name in current_driver.contexts if name.startswith("CHROMIUM")), False)

    context = WebDriverWait(driver, timeout).until(find_context)
    if not isinstance(context, str):
        raise RuntimeError(f"CHROMIUM context not found; available contexts: {driver.contexts}")
    return context


def switch_to_chromium(driver, context: str | None = None, timeout: float = 20.0) -> str:
    selected = context or chromium_context(driver, timeout)
    driver.switch_to.context(selected)
    return selected


def switch_to_native(driver) -> None:
    driver.switch_to.context("NATIVE_APP")
