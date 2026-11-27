from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from appium.webdriver.common.appiumby import AppiumBy
from selenium.common.exceptions import TimeoutException
from selenium.webdriver.support.ui import WebDriverWait

from .contexts import switch_to_chromium, switch_to_native
from .geometry import NativePoint, viewport_element_center


@dataclass(frozen=True)
class NewTabObservation:
    point: NativePoint
    menu_label: str
    labels: list[str]
    handles_before: list[str]
    new_handles: list[str]
    resulting_urls: list[str]
    menu_screenshot: str
    menu_hierarchy: str


class NativeActionUnavailable(RuntimeError):
    """A populated native link menu lacks the exact requested command."""


def _save_native_evidence(driver, screenshot: Path, hierarchy: Path) -> list[str]:
    screenshot.parent.mkdir(parents=True, exist_ok=True)
    hierarchy.parent.mkdir(parents=True, exist_ok=True)
    source = driver.page_source
    hierarchy.write_text(source, encoding="utf-8")
    if not driver.save_screenshot(str(screenshot)):
        raise RuntimeError(f"Appium did not save screenshot: {screenshot}")
    return [value for value in re.findall(r'(?:text|content-desc)="([^"]+)"', source) if value]


def _exact_menu_item(driver, label: str, timeout: float):
    selector = f'new UiSelector().text("{label}")'
    return WebDriverWait(driver, timeout).until(
        lambda current: current.find_element(AppiumBy.ANDROID_UIAUTOMATOR, selector)
    )


def open_link_in_new_tab(
    driver,
    element,
    chromium: str,
    screenshot: Path,
    hierarchy: Path,
    *,
    duration_ms: int = 1500,
    allow_group_fallback: bool = False,
    timeout: float = 15.0,
    requested_label: str = 'Open in new tab',
) -> NewTabObservation:
    if requested_label not in {'Open in new tab', 'Open in new window'}:
        raise ValueError('Unreviewed native command')
    point = viewport_element_center(driver, element)
    handles_before = list(driver.window_handles)
    switch_to_native(driver)
    driver.execute_script(
        "mobile: longClickGesture",
        {"x": point.x, "y": point.y, "duration": duration_ms},
    )
    labels = _save_native_evidence(driver, screenshot, hierarchy)

    selected_label = requested_label
    try:
        menu_item = _exact_menu_item(driver, selected_label, 8.0)
    except TimeoutException as exact_error:
        if not allow_group_fallback or requested_label != 'Open in new tab':
            source = hierarchy.read_text(encoding="utf-8")
            error_type = NativeActionUnavailable if "context_menu" in source and labels else RuntimeError
            raise error_type(
                f"Native Chrome menu did not expose the exact '{selected_label}' item. "
                f"Visible labels: {labels}. Evidence: {screenshot}, {hierarchy}"
            ) from exact_error
        selected_label = "Open in new tab in group"
        menu_item = _exact_menu_item(driver, selected_label, 4.0)

    menu_item.click()
    switch_to_chromium(driver, chromium)
    try:
        WebDriverWait(driver, timeout).until(lambda current: len(current.window_handles) > len(handles_before))
    except TimeoutException:
        # A browser may refuse the destination (notably a top-level data: URL).
        # Keep the menu evidence and let the oracle classify absent navigation.
        pass
    new_handles = [handle for handle in driver.window_handles if handle not in handles_before]
    resulting_urls: list[str] = []
    for handle in new_handles:
        driver.switch_to.window(handle)
        resulting_urls.append(driver.current_url)
    return NewTabObservation(
        point=point,
        menu_label=selected_label,
        labels=labels,
        handles_before=handles_before,
        new_handles=new_handles,
        resulting_urls=resulting_urls,
        menu_screenshot=str(screenshot),
        menu_hierarchy=str(hierarchy),
    )
