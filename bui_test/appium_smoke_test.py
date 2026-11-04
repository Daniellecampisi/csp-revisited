
from appium import webdriver
from appium.options.android import UiAutomator2Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

APPIUM_SERVER = "http://127.0.0.1:4723"
DEVICE_UDID = "emulator-5554"
TEST_URL = "http://10.0.2.2:8080/bui_test/index.html"

driver = None

try:
    print("\n===== APPIUM CHROME SMOKE TEST =====")

    options = UiAutomator2Options()
    options.platform_name = "Android"
    options.automation_name = "UiAutomator2"
    options.device_name = DEVICE_UDID
    options.udid = DEVICE_UDID
    options.browser_name = "Chrome"
    options.no_reset = True

    print("[1] Creating Chrome session...")

    driver = webdriver.Remote(
        command_executor=APPIUM_SERVER,
        options=options
    )

    print("[PASS] Appium session created!")
    print("Session ID:", driver.session_id)

    driver.set_page_load_timeout(30)

    print("[2] Opening thesis test page...")
    driver.get(TEST_URL)

    WebDriverWait(driver, 20).until(
        lambda d: d.execute_script(
            "return document.readyState"
        ) == "complete"
    )

    print("Page title:", driver.title)
    print("Current URL:", driver.current_url)
    print("Contexts:", driver.contexts)

    print("[3] Switching to Chrome web context...")

    driver.switch_to.context("CHROMIUM")

    print("Current context:", driver.current_context)

    print("[4] Checking whether target exists in the DOM...")

    dom_check = driver.execute_script(
        "return !!document.querySelector('#target-link');"
    )

    print("Target exists:", dom_check)

    print("[5] Finding target link using CSS selector...")

    link = WebDriverWait(driver, 20).until(
        EC.presence_of_element_located(
            (By.CSS_SELECTOR, "#target-link")
        )
    )

    print("[PASS] Target link located!")
    print("Link text:", link.text)
    print("Link href:", link.get_attribute("href"))

    assert driver.title == "BUI CSP Test"
    assert link.get_attribute("href").startswith("javascript:")

    print("\n===== SMOKE TEST PASSED =====")

except Exception as error:
    print("\n===== SMOKE TEST FAILED =====")
    print(type(error).__name__, str(error))
    raise

finally:
    if driver:
        print("\nClosing Appium session...")
        driver.quit()
