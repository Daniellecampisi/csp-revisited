import subprocess
import sys
import time
from urllib.parse import urlparse

from appium import webdriver
from appium.options.android import UiAutomator2Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

SERVER = "http://127.0.0.1:4723"
UDID = "emulator-5554"
START_URL = "http://10.0.2.2:8080/bui_test/back_start.html"
PAGE1_PATH = "/bui_test/back_start.html"
PAGE2_PATH = "/bui_test/back_second.html"

driver = None

def page_path(url):
    return urlparse(url).path

try:
    print("\n===== ANDROID BACK NAVIGATION TEST =====")

    print("[1/5] Creating Appium session...")

    caps = {
        "platformName": "Android",
        "browserName": "Chrome",
        "appium:automationName": "UiAutomator2",
        "appium:deviceName": UDID,
        "appium:udid": UDID,
        "appium:chromedriverAutodownload": True,
        "appium:newCommandTimeout": 120
    }

    options = UiAutomator2Options().load_capabilities(caps)
    driver = webdriver.Remote(SERVER, options=options)

    print("[PASS] Appium session created!")

    print("[2/5] Opening starting page...")
    driver.get(START_URL)

    contexts = driver.contexts
    print("Available contexts:", contexts)

    web_context = next(
        (c for c in contexts if c.startswith("CHROMIUM")), None
    )

    if not web_context:
        raise RuntimeError("Chrome web context was not found.")

    driver.switch_to.context(web_context)

    WebDriverWait(driver, 20).until(
        lambda d: d.find_element(By.CSS_SELECTOR, "#page-marker").text.strip() == "PAGE 1"
    )

    print("[PASS] PAGE 1 loaded:", driver.current_url)

    print("[3/5] Tapping link to PAGE 2...")

    link = WebDriverWait(driver, 15).until(
        EC.element_to_be_clickable((By.CSS_SELECTOR, "a#go-page-2"))
    )
    link.click()

    WebDriverWait(driver, 20).until(
        lambda d: page_path(d.current_url) == PAGE2_PATH
    )

    print("[PASS] Navigated to PAGE 2:", driver.current_url)
    driver.save_screenshot("back_demo_page2.png")

    print("[4/5] Sending native Android BACK key through ADB...")

    subprocess.run(
        ["adb", "-s", UDID, "shell", "input", "keyevent", "4"],
        check=True,
        timeout=10
    )

    deadline = time.time() + 15
    returned = False

    while time.time() < deadline:
        try:
            if page_path(driver.current_url) == PAGE1_PATH:
                returned = True
                break
        except Exception:
            pass
        time.sleep(0.25)

    if not returned:
        raise RuntimeError(
            "Android Back was sent, but Chrome did not return to PAGE 1."
        )

    marker = driver.find_element(By.CSS_SELECTOR, "#page-marker").text.strip()

    if marker != "PAGE 1":
        raise RuntimeError("Returned URL did not show PAGE 1.")

    driver.save_screenshot("back_demo_page1.png")

    print("[PASS] Returned to PAGE 1:", driver.current_url)

    print("\n===== TEST PASSED =====")
    print("PAGE 2 -> ANDROID BACK -> PAGE 1")
    print("Screenshots saved:")
    print("  back_demo_page2.png")
    print("  back_demo_page1.png")

except Exception as error:
    print("\n===== TEST FAILED =====")
    print(type(error).__name__ + ":", error)

    if driver:
        try:
            driver.save_screenshot("back_demo_failure.png")
        except Exception:
            pass

    sys.exit(1)

finally:
    if driver:
        driver.quit()
        print("Appium session closed.")


