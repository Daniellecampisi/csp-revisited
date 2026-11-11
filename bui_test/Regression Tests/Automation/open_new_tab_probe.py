
import re
import sys
import time
from pathlib import Path

from appium import webdriver
from appium.options.android import UiAutomator2Options
from appium.webdriver.common.appiumby import AppiumBy
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait


SERVER = "http://127.0.0.1:4723"
UDID = "emulator-5554"

START_URL = (
    "http://10.0.2.2:8080/bui_test/back_start.html"
)

driver = None

try:
    print("\n===== ANDROID OPEN IN NEW TAB PROBE =====")

    # Start Chrome through Appium.
    print("[1] Creating Appium session...")

   
    caps = {
        "platformName": "Android",
        "browserName": "Chrome",
        "appium:automationName": "UiAutomator2",
        "appium:deviceName": UDID,
        "appium:udid": UDID,
        "appium:chromedriverAutodownload": True,
        "appium:newCommandTimeout": 120,
        "appium:adbExecTimeout": 60000,

        # Prevent ChromeDriver from adding its Android
        # --disable-fre switch.
        "goog:chromeOptions": {
            "excludeSwitches": ["disable-fre"]
        }
    }


    options = UiAutomator2Options().load_capabilities(caps)
    driver = webdriver.Remote(SERVER, options=options)

    print("[PASS] Session created.")

    # Find the Chrome browser context.
    contexts = driver.contexts
    print("Contexts:", contexts)

    web_context = next(
        (c for c in contexts if c.startswith("CHROMIUM")),
        None
    )

    if not web_context:
        raise RuntimeError("CHROMIUM context not found.")

    driver.switch_to.context(web_context)

    # Load PAGE 1 and locate the link.
    print("[2] Opening PAGE 1...")

    driver.get(START_URL)

    link = WebDriverWait(driver, 20).until(
        lambda d: d.find_element(
            By.CSS_SELECTOR, "a#go-page-2"
        )
    )

    print("[PASS] Link found:", link.text)
    print("Link destination:", link.get_attribute("href"))

    # Translate the web element bounds to native coordinates.
    print("[3] Calculating native screen coordinates...")

    rect = driver.execute_script(
        "mobile: viewportElementRect",
        {"elementId": link.id}
    )

    x = int(rect["x"] + rect["width"] / 2)
    y = int(rect["y"] + rect["height"] / 2)

    print("Element bounds:", rect)
    print("Long-press coordinates:", x, y)

    handles_before = set(driver.window_handles)
    print("Tabs before:", len(handles_before))

    # Switch to Android's native context.
    print("[4] Performing native Android long press...")

    driver.switch_to.context("NATIVE_APP")

    driver.execute_script(
        "mobile: longClickGesture",
        {
            "x": x,
            "y": y,
            "duration": 1500
        }
    )

    time.sleep(1)

    # Save diagnostic evidence before selecting anything.
    print("[5] Inspecting the Chrome context menu...")

    native_source = driver.page_source

    Path("context_menu_native.xml").write_text(
        native_source,
        encoding="utf-8"
    )

    driver.save_screenshot("context_menu_probe.png")

    labels = re.findall(
        r'(?:text|content-desc)="([^"]+)"',
        native_source
    )

    print("Visible accessibility labels:")
    for label in labels:
        print("  ", label)

    if "Open in new tab" not in native_source:
        raise RuntimeError(
            "The native menu did not expose 'Open in new tab'. "
            "Check context_menu_probe.png and "
            "context_menu_native.xml."
        )

    print("[PASS] Open in new tab found in native UI.")

    menu_item = WebDriverWait(driver, 8).until(
        lambda d: d.find_element(
            AppiumBy.ANDROID_UIAUTOMATOR,
            'new UiSelector().textContains("Open in new tab")'
        )
    )

    menu_item.click()

    print("[PASS] Selected Open in new tab.")

    # Return to Chrome's web context.
    driver.switch_to.context(web_context)

    WebDriverWait(driver, 15).until(
        lambda d: len(d.window_handles) > len(handles_before)
    )

    new_handles = [
        h for h in driver.window_handles
        if h not in handles_before
    ]

    print("\n===== TEST PASSED =====")
    print("New tab(s) created:", len(new_handles))

    for handle in new_handles:
        driver.switch_to.window(handle)
        print("New tab URL:", driver.current_url)

    print("\nEvidence saved:")
    print("  context_menu_probe.png")
    print("  context_menu_native.xml")

except Exception as error:
    print("\n===== PROBE FAILED =====")
    print(type(error).__name__ + ":", error)

    if driver:
        try:
            driver.save_screenshot("context_menu_failure.png")
            Path("context_menu_failure.xml").write_text(
                driver.page_source,
                encoding="utf-8"
            )
            print("Failure screenshot and UI hierarchy saved.")
        except Exception:
            pass

    sys.exit(1)

finally:
    if driver:
        driver.quit()
        print("Appium session closed.")
