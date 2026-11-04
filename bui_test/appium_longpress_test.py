
import time

from appium import webdriver
from appium.options.android import UiAutomator2Options
from appium.webdriver.common.appiumby import AppiumBy

from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

from selenium.webdriver.common.actions.action_builder import ActionBuilder
from selenium.webdriver.common.actions.pointer_input import PointerInput
from selenium.webdriver.common.actions import interaction

APPIUM_SERVER = "http://127.0.0.1:4723"
DEVICE_UDID = "emulator-5554"
TEST_URL = "http://10.0.2.2:8080/bui_test/index.html"

driver = None

try:
    print("\n===== W3C TOUCH LONG-PRESS TEST =====")

    options = UiAutomator2Options()
    options.platform_name = "Android"
    options.automation_name = "UiAutomator2"
    options.device_name = DEVICE_UDID
    options.udid = DEVICE_UDID
    options.browser_name = "Chrome"
    options.no_reset = True

    print("[1] Creating Appium session...")

    driver = webdriver.Remote(
        command_executor=APPIUM_SERVER,
        options=options
    )

    driver.set_page_load_timeout(30)

    print("[PASS] Session:", driver.session_id)

    print("[2] Switching to Chrome...")

    driver.switch_to.context("CHROMIUM")

    print("[3] Opening CSP page...")

    driver.get(TEST_URL)

    link = WebDriverWait(driver, 20).until(
        EC.visibility_of_element_located(
            (By.CSS_SELECTOR, "#target-link")
        )
    )

    print("[PASS] Found:", link.text)

    print("[4] Scrolling link into view...")

    driver.execute_script(
        """
        arguments[0].scrollIntoView({
            block: 'center',
            inline: 'center'
        });
        """,
        link
    )

    time.sleep(1)

    print("[5] Preparing W3C touch pointer...")

    touch = PointerInput(
        interaction.POINTER_TOUCH,
        "finger"
    )

    actions = ActionBuilder(
        driver,
        mouse=touch
    )

    pointer = actions.pointer_action

    print("[6] Pressing and holding target for 1.8 seconds...")

    pointer.move_to(link)
    pointer.pointer_down()
    pointer.pause(1.8)
    pointer.pointer_up()

    actions.perform()

    print("[PASS] Touch action sequence completed.")

    time.sleep(2)

    print("[7] Inspecting native Chrome menu...")

    driver.switch_to.context("NATIVE_APP")

    elements = driver.find_elements(
        AppiumBy.CLASS_NAME,
        "android.widget.TextView"
    )

    visible_text = []

    for element in elements:
        try:
            if element.is_displayed() and element.text:
                visible_text.append(element.text)
        except Exception:
            pass

    print("\n===== NATIVE MENU TEXT =====")

    for text in visible_text:
        print("-", text)

    menu_found = any(
        "open in new tab" in text.lower()
        for text in visible_text
    )

    if menu_found:
        print("\n[PASS] OPEN IN NEW TAB DETECTED!")
    else:
        print("\n[CHECK] Menu text was not detected.")
        print("[CHECK] Inspect the emulator screen.")

    print("\n===== DIAGNOSTIC FINISHED =====")

except Exception as error:
    print("\n===== TEST FAILED =====")
    print(type(error).__name__, str(error))
    raise

finally:
    if driver:
        print("\nClosing Appium session...")
        driver.quit()
