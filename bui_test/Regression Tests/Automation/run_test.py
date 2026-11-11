
import os
import shutil
import subprocess
import time
from pathlib import Path
from urllib.request import urlopen

from appium import webdriver
from appium.options.android import UiAutomator2Options
from appium.webdriver.common.appiumby import AppiumBy

from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC

from selenium.common.exceptions import (
    TimeoutException,
    WebDriverException,
    UnexpectedAlertPresentException,
)


# ============================================================
# CONFIGURATION
# ============================================================

APPIUM_SERVER = "http://127.0.0.1:4723"

DEVICE_UDID = "emulator-5554"

TEST_URL = "http://10.0.2.2:8080/bui_test/index.html"

EXPECTED_TITLE = "BUI CSP Test"

EXPECTED_ALERT_TEXT = "CSP Bypassed via BUI Context!"

# True:
#   The test expects the JavaScript alert to execute.
#   An alert indicates the tested CSP bypass behavior.
#
# False:
#   The test expects CSP to block the javascript: URL.
#   No alert is considered successful CSP enforcement.

# change based on what testing 
EXPECT_ALERT = True

ADB_TIMEOUT = 120

WEB_CONTEXT_TIMEOUT = 45

ELEMENT_TIMEOUT = 20

NEW_TAB_TIMEOUT = 15

ALERT_TIMEOUT = 5


# ============================================================
# STEP 1: LOCATE THE CORRECT ADB EXECUTABLE
# ============================================================

def find_adb():

    sdk_roots = [
        os.environ.get("ANDROID_SDK_ROOT"),
        os.environ.get("ANDROID_HOME"),
        str(
            Path(os.environ.get("LOCALAPPDATA", ""))
            / "Android"
            / "Sdk"
        ),
    ]

    for root in sdk_roots:

        if not root:
            continue

        candidate = (
            Path(root)
            / "platform-tools"
            / "adb.exe"
        )

        if candidate.is_file():
            return str(candidate)

    adb_path = shutil.which("adb")

    if adb_path:
        return adb_path

    raise RuntimeError(
        "ADB executable was not found.\n"
        "Check ANDROID_HOME and your Android SDK installation."
    )


ADB = find_adb()


# ============================================================
# STEP 2: ADB HELPER FUNCTIONS
# ============================================================

def run_adb(*arguments, timeout=15):

    command = [
        ADB,
        *arguments
    ]

    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False
    )


def get_device_state():

    result = run_adb("devices")

    for line in result.stdout.splitlines():

        parts = line.strip().split()

        if len(parts) >= 2:

            if parts[0] == DEVICE_UDID:
                return parts[1]

    return "not found"


def wait_for_emulator(timeout=ADB_TIMEOUT):

    print("\n[ADB] Checking Android emulator...")

    print("[ADB] Executable:", ADB)

    version = run_adb("version")

    print(version.stdout.strip())

    state = get_device_state()

    print("[ADB] Initial device state:", state)

    # Attempt to reconnect offline devices.
    # Do not kill or restart the ADB server.

    if state == "offline":

        print("[ADB] Device is offline.")

        print("[ADB] Attempting adb reconnect offline...")

        run_adb(
            "reconnect",
            "offline"
        )

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:

        state = get_device_state()

        if state == "device":

            boot_result = run_adb(
                "-s",
                DEVICE_UDID,
                "shell",
                "getprop",
                "sys.boot_completed"
            )

            boot_completed = boot_result.stdout.strip()

            if boot_result.returncode == 0 and boot_completed == "1":

                print("[ADB] Emulator is online.")

                print("[ADB] Android boot completed.")

                api_result = run_adb(
                    "-s",
                    DEVICE_UDID,
                    "shell",
                    "getprop",
                    "ro.build.version.sdk"
                )

                print(
                    "[ADB] Android API level:",
                    api_result.stdout.strip()
                )

                return

        print(
            f"[ADB] Waiting... state={state}"
        )

        time.sleep(2)

    devices = run_adb("devices", "-l")

    raise RuntimeError(
        "\nADB CONNECTION FAILED.\n\n"
        f"Expected device: {DEVICE_UDID}\n"
        f"Last detected state: {state}\n\n"
        "ADB devices output:\n"
        f"{devices.stdout}\n\n"
        "Try the following:\n"
        "1. Close the Android emulator.\n"
        "2. Open Android Studio Device Manager.\n"
        "3. Select Cold Boot Now.\n"
        "4. Wait until Android reaches its home screen.\n"
        "5. Run adb devices -l again."
    )


# ============================================================
# STEP 3: CHECK APPIUM SERVER
# ============================================================

def check_appium_server():

    print("\n[APPIUM] Checking server...")

    try:

        with urlopen(
            APPIUM_SERVER + "/status",
            timeout=5
        ) as response:

            print(
                "[APPIUM] Server HTTP status:",
                response.status
            )

            return True

    except Exception as error:

        raise RuntimeError(
            "Cannot reach Appium server at "
            f"{APPIUM_SERVER}.\n"
            "Make sure Terminal 1 is running Appium."
        ) from error


# ============================================================
# STEP 4: APPIUM CAPABILITIES
# ============================================================

def create_options():

    options = UiAutomator2Options()

    options.platform_name = "Android"

    options.automation_name = "UiAutomator2"

    options.device_name = DEVICE_UDID

    # Explicit device selection is important.
    options.set_capability(
        "udid",
        DEVICE_UDID
    )

    # Launch Chrome rather than a native application.
    options.browser_name = "Chrome"

    options.no_reset = True

    # Android / UiAutomator2 stability.

    options.set_capability(
        "adbExecTimeout",
        60000
    )

    options.set_capability(
        "suppressKillServer",
        True
    )

    options.set_capability(
        "uiautomator2ServerLaunchTimeout",
        60000
    )

    options.set_capability(
        "uiautomator2ServerReadTimeout",
        120000
    )

    # Prevent empty web contexts from being selected.
    options.set_capability(
        "ensureWebviewsHavePages",
        True
    )

    # ChromeDriver options.
    # The Python client adds the appium: prefix.

    options.set_capability(
        "chromeOptions",
        {
            "args": [
                "--disable-fre",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-sync",
            ]
        }
    )

    # Collect browser console messages for diagnostics.

    options.set_capability(
        "chromeLoggingPrefs",
        {
            "browser": "ALL"
        }
    )

    # Preserve an unexpected JavaScript alert so our test
    # can inspect and accept it instead of having it
    # automatically dismissed.

    options.set_capability(
        "unhandledPromptBehavior",
        "ignore"
    )

    return options


# ============================================================
# STEP 5: FIND THE CHROME WEB CONTEXT
# ============================================================

def wait_for_browser_context(driver):

    print("\n[CONTEXT] Waiting for Chrome web context...")

    def find_context(d):

        try:

            contexts = d.contexts

            print(
                "[CONTEXT] Available:",
                contexts
            )

            web_contexts = [
                context
                for context in contexts
                if context != "NATIVE_APP"
            ]

            if not web_contexts:
                return False

            # Prefer Chromium if available.

            chromium = next(
                (
                    context
                    for context in web_contexts
                    if "CHROM" in context.upper()
                ),
                None
            )

            return chromium or web_contexts[0]

        except WebDriverException:

            return False

    context = WebDriverWait(
        driver,
        WEB_CONTEXT_TIMEOUT,
        poll_frequency=1
    ).until(find_context)

    print(
        "[CONTEXT] Selected browser context:",
        context
    )

    driver.switch_to.context(context)

    return context


# ============================================================
# STEP 6: FIND THE CORRECT CHROME WINDOW
# ============================================================

def find_test_window(driver):

    print("\n[WINDOW] Inspecting Chrome windows...")

    handles = WebDriverWait(
        driver,
        20
    ).until(
        lambda d: d.window_handles or False
    )

    print("[WINDOW] Handles:", handles)

    target_handle = None

    # First look for an already loaded test page.

    for handle in handles:

        try:

            driver.switch_to.window(handle)

            current_url = driver.current_url

            current_title = driver.title

            print(
                "[WINDOW]",
                handle,
                current_url,
                current_title
            )

            if (
                "10.0.2.2:8080" in current_url
                or current_title == EXPECTED_TITLE
            ):

                target_handle = handle

                break

        except WebDriverException:

            continue

    # If the page does not exist yet, navigate the
    # initial browser tab rather than remaining on
    # Chrome's blank / new-tab page.

    if target_handle is None:

        print("[WINDOW] Test page not found.")

        print("[WINDOW] Navigating the initial Chrome tab...")

        driver.switch_to.window(handles[0])

        driver.get(TEST_URL)

        WebDriverWait(
            driver,
            ELEMENT_TIMEOUT
        ).until(
            lambda d: (
                "10.0.2.2:8080" in d.current_url
                and d.execute_script(
                    "return document.readyState"
                ) == "complete"
            )
        )

        # Enumerate handles again to avoid assuming that
        # navigation remained on the previously selected tab.

        for handle in driver.window_handles:

            try:

                driver.switch_to.window(handle)

                if (
                    "10.0.2.2:8080" in driver.current_url
                    or driver.title == EXPECTED_TITLE
                ):

                    target_handle = handle

                    break

            except WebDriverException:

                continue

    if target_handle is None:

        raise RuntimeError(
            "Could not identify the target Chrome window."
        )

    driver.switch_to.window(target_handle)

    print(
        "[WINDOW] Target window selected:",
        target_handle
    )

    print("[WINDOW] URL:", driver.current_url)

    print("[WINDOW] Title:", driver.title)

    if driver.title != EXPECTED_TITLE:

        raise AssertionError(
            f"Unexpected page title: {driver.title}"
        )

    return target_handle


# ============================================================
# STEP 7: PERFORM A LONG PRESS ON THE TARGET LINK
# ============================================================

def long_press_link(driver, link):

    print("\n[GESTURE] Scrolling target link into view...")

    driver.execute_script(
        """
        arguments[0].scrollIntoView({
            block: 'center',
            inline: 'center'
        });
        """,
        link
    )

    print("[GESTURE] Performing 1.5-second long press...")

    try:

        # Preferred approach: long-click the Chrome element.

        driver.execute_script(
            "mobile: longClickGesture",
            {
                "elementId": link.id,
                "duration": 1500
            }
        )

    except WebDriverException as first_error:

        print(
            "[GESTURE] Element gesture failed:",
            str(first_error)[:300]
        )

        print(
            "[GESTURE] Trying native screen coordinates..."
        )

        try:

            # This method accounts for scroll offsets,
            # display density, and the webview position.
            # It requires UiAutomator2 driver 8.6.0 or later.

            rect = driver.execute_script(
                "mobile: viewportElementRect",
                {
                    "elementId": link.id
                }
            )

            x = int(rect["x"] + rect["width"] / 2)

            y = int(rect["y"] + rect["height"] / 2)

            print(
                "[GESTURE] Native coordinates:",
                x,
                y
            )

            driver.switch_to.context("NATIVE_APP")

            driver.execute_script(
                "mobile: longClickGesture",
                {
                    "x": x,
                    "y": y,
                    "duration": 1500
                }
            )

        except WebDriverException as second_error:

            raise RuntimeError(
                "Both long-click methods failed.\n"
                f"Element gesture: {first_error}\n"
                f"Coordinate gesture: {second_error}"
            ) from second_error

    print("[GESTURE] Long press completed.")


# ============================================================
# STEP 8: SELECT CHROME'S NATIVE CONTEXT MENU
# ============================================================

def select_open_new_tab(driver):

    print("\n[MENU] Switching to native Chrome interface...")

    driver.switch_to.context("NATIVE_APP")

    menu_item = None

    # The exact wording varies between Chrome versions.
    # Try the exact label first.

    selectors = [

        'new UiSelector().text("Open in new tab")',

        'new UiSelector().textContains("Open in new tab")',

    ]

    for selector in selectors:

        try:

            print(
                "[MENU] Searching with:",
                selector
            )

            menu_item = WebDriverWait(
                driver,
                5
            ).until(
                EC.element_to_be_clickable(
                    (
                        AppiumBy.ANDROID_UIAUTOMATOR,
                        selector
                    )
                )
            )

            if menu_item:
                break

        except TimeoutException:

            continue

    if menu_item is None:

        print("\n[MENU] Could not find the menu option.")

        print("[MENU] Visible native text elements:")

        for element in driver.find_elements(
            AppiumBy.CLASS_NAME,
            "android.widget.TextView"
        ):

            try:

                if element.is_displayed() and element.text:

                    print("  -", element.text)

            except WebDriverException:

                pass

        raise RuntimeError(
            "Chrome's Open in new tab menu item was not found."
        )

    print(
        "[MENU] Found:",
        menu_item.text
    )

    menu_item.click()

    print("[MENU] Open in new tab selected.")

    return True


# ============================================================
# STEP 9: WAIT FOR AND SELECT THE NEW CHROME WINDOW
# ============================================================

def switch_to_new_tab(driver, browser_context, old_handles):

    print("\n[WINDOW] Switching back to Chrome web context...")

    driver.switch_to.context(browser_context)

    print("[WINDOW] Waiting for new tab...")

    def detect_new_tab(d):

        current_handles = d.window_handles

        new_handles = [
            handle
            for handle in current_handles
            if handle not in old_handles
        ]

        if new_handles:

            return new_handles[0]

        return False

    try:

        new_handle = WebDriverWait(
            driver,
            NEW_TAB_TIMEOUT,
            poll_frequency=0.5
        ).until(detect_new_tab)

    except UnexpectedAlertPresentException:

        # An immediately executed javascript: URI can
        # produce an alert before the handle enumeration
        # command finishes.

        print(
            "[WINDOW] An alert appeared before window "
            "enumeration completed."
        )

        return None

    print(
        "[WINDOW] New tab detected:",
        new_handle
    )

    driver.switch_to.window(new_handle)

    print("[WINDOW] Current URL:", driver.current_url)

    print("[WINDOW] Current title:", driver.title)

    return new_handle


# ============================================================
# STEP 10: CAPTURE AND ACCEPT JAVASCRIPT ALERT
# ============================================================

def verify_javascript_alert(driver):

    print("\n[ALERT] Waiting for JavaScript alert...")

    try:

        alert = WebDriverWait(
            driver,
            ALERT_TIMEOUT,
            poll_frequency=0.25
        ).until(
            EC.alert_is_present()
        )

        print("[ALERT] JavaScript alert detected!")

        alert_text = alert.text

        print(
            "[ALERT] Alert message:",
            alert_text
        )

        # Always accept the alert before asserting,
        # so a failed assertion does not leave Chrome blocked.

        alert.accept()

        print("[ALERT] Alert successfully accepted.")

        if alert_text != EXPECTED_ALERT_TEXT:

            raise AssertionError(
                "The alert appeared, but its message was incorrect.\n"
                f"Expected: {EXPECTED_ALERT_TEXT}\n"
                f"Actual: {alert_text}"
            )

        if not EXPECT_ALERT:

            raise AssertionError(
                "CSP BYPASS DETECTED: The JavaScript alert "
                "executed although strict CSP blocking was expected."
            )

        print(
            "\nSUCCESS: JavaScript alert execution confirmed."
        )

        return True

    except TimeoutException:

        print(
            "\n[ALERT] No JavaScript alert appeared."
        )

        # Collect available Chrome browser console messages.

        try:

            logs = driver.get_log("browser")

            print("\n[CHROME] Browser console:")

            for entry in logs[-20:]:

                print(
                    entry.get("level"),
                    entry.get("message")
                )

        except WebDriverException as error:

            print(
                "[CHROME] Could not retrieve browser logs:",
                str(error)[:300]
            )

        if EXPECT_ALERT:

            raise AssertionError(
                "\nEXPECTED ALERT WAS NOT DETECTED.\n\n"
                "Possible explanations:\n"
                "1. CSP blocked the javascript: URL.\n"
                "2. Chrome did not execute the URL in the new tab.\n"
                "3. The new tab did not become the active WebDriver target.\n"
                "4. ChromeDriver or its DevTools connection failed.\n\n"
                "This is no longer the original ADB device-offline "
                "failure. Inspect the Appium and Chrome logs."
            )

        print(
            "\nSUCCESS: No alert appeared. "
            "CSP enforcement is consistent with the expected result."
        )

        return False


# ============================================================
# MAIN TEST
# ============================================================

driver = None

test_success = False

try:

    print("=" * 65)

    print("ANDROID CHROME CSP / BUI AUTOMATION TEST")

    print("=" * 65)

    # ADB must be healthy before Appium session creation.

    wait_for_emulator()

    # Make sure the Appium server is running.

    check_appium_server()

    # Initialize capabilities.

    options = create_options()

    print("\n[SESSION] Creating Appium Chrome session...")

    driver = webdriver.Remote(
        command_executor=APPIUM_SERVER,
        options=options
    )

    print("[SESSION] Appium session established.")

    print(
        "[SESSION] Session ID:",
        driver.session_id
    )

    driver.implicitly_wait(0)

    driver.set_page_load_timeout(30)

    # Identify the actual Chrome browser context.

    browser_context = wait_for_browser_context(driver)

    # Locate the correct initial tab and navigate to the test page.

    initial_handle = find_test_window(driver)

    # Locate the CSP target.

    print("\n[TEST] Searching for a#target-link...")

    wait = WebDriverWait(
        driver,
        ELEMENT_TIMEOUT
    )

    link = wait.until(
        EC.visibility_of_element_located(
            (
                By.CSS_SELECTOR,
                "a#target-link"
            )
        )
    )

    print("[TEST] Target link found:", link.text)

    href = link.get_attribute("href")

    print("[TEST] Link href:", href)

    if not href or not href.lower().startswith("javascript:"):

        raise AssertionError(
            "The target element does not have a javascript: URI."
        )

    print(
        "[TEST] Link HTML:",
        link.get_attribute("outerHTML")
    )

    # Save the old handles before opening the new tab.

    old_handles = set(driver.window_handles)

    print(
        "[WINDOW] Existing handles before long press:",
        old_handles
    )

    # Long-press the target.

    long_press_link(driver, link)

    # Select Chrome's native context-menu action.

    select_open_new_tab(driver)

    # Switch into the tab created by Chrome.

    new_handle = switch_to_new_tab(
        driver,
        browser_context,
        old_handles
    )

    if new_handle is None:

        print(
            "[WINDOW] Checking alert before attempting "
            "another browser command."
        )

    # Verify and handle the JavaScript alert.

    result = verify_javascript_alert(driver)

    print("\n" + "=" * 65)

    print("TEST COMPLETED")

    print("=" * 65)

    if result:

        print("RESULT: JAVASCRIPT EXECUTION CONFIRMED")

    else:

        print("RESULT: CSP BLOCKING CONFIRMED")

    test_success = True


except Exception as error:

    print("\n" + "=" * 65)

    print("TEST FAILED")

    print("=" * 65)

    print(
        "Exception:",
        type(error).__name__
    )

    print(
        "Details:",
        str(error)
    )

    if driver:

        try:

            print(
                "[DIAGNOSTICS] Current context:",
                driver.current_context
            )

            print(
                "[DIAGNOSTICS] Contexts:",
                driver.contexts
            )

            print(
                "[DIAGNOSTICS] Window handles:",
                driver.window_handles
            )

        except Exception:

            pass

    raise


finally:

    if driver:

        print("\n[SESSION] Closing Appium session...")

        try:

            driver.quit()

            print("[SESSION] Session closed.")

        except Exception as error:

            print(
                "[SESSION] Could not close cleanly:",
                str(error)
            )

print(
    "\nFINAL RESULT:",
    "PASS" if test_success else "FAIL"
)
