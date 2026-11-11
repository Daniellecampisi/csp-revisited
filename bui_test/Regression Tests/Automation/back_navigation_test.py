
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

EXPECTED_CSP = "script-src 'none';"

driver = None


def page_path(url):
    return urlparse(url).path


def check_csp(driver, label):
    """
    Check that PAGE 1 declares the expected CSP policy,
    then attempt to execute an inline script.

    The browser should block that script and emit a
    securitypolicyviolation event.
    """

    print(f"\n--- CSP CHECK: {label} ---")

    # 1. Read the CSP meta tag.
    policy = driver.execute_script("""
        const meta = document.querySelector(
            'meta[http-equiv="Content-Security-Policy"]'
        );

        return meta ? meta.content.trim() : null;
    """)

    print("Declared policy:", policy)

    if policy != EXPECTED_CSP:
        raise RuntimeError(
            f"Expected CSP '{EXPECTED_CSP}', but found '{policy}'."
        )

    # 2. Install a listener to capture CSP violation events.
    driver.execute_script("""
        window.__cspViolations = [];

        window.__cspProbeExecuted = false;

        window.addEventListener("securitypolicyviolation", function(e) {
            window.__cspViolations.push({
                directive: e.violatedDirective,
                effectiveDirective: e.effectiveDirective,
                blockedURI: e.blockedURI,
                disposition: e.disposition
            });
        });
    """)

    # 3. Create an inline script.
    # WebDriver injects this setup code, but the script element
    # we create is subject to the page's CSP policy.
    driver.execute_script("""
        const script = document.createElement("script");

        script.id = "csp-probe";
        script.textContent =
            "window.__cspProbeExecuted = true;";

        document.head.appendChild(script);
    """)

    # 4. Wait for Chrome to report the CSP violation.
    # IMPORTANT: JavaScript returns a boolean here, not an integer
    # that Python needs to pass to len().
    try:
        WebDriverWait(driver, 10).until(
            lambda d: d.execute_script(
                "return window.__cspViolations.length > 0;"
            )
        )
    except Exception as error:
        executed = driver.execute_script(
            "return window.__cspProbeExecuted;"
        )

        raise RuntimeError(
            "No CSP violation event was captured within 10 seconds. "
            f"Probe executed: {executed}. "
            "Check the page's CSP policy and Chrome behavior."
        ) from error

    # 5. Read the results.
    executed = driver.execute_script(
        "return window.__cspProbeExecuted;"
    )

    violations = driver.execute_script(
        "return window.__cspViolations;"
    )

    # Remove the test script element.
    driver.execute_script("""
        const script = document.getElementById("csp-probe");
        if (script) {
            script.remove();
        }
    """)

    # 6. Verify the result.
    if executed:
        raise RuntimeError(
            "CSP FAILED: The inline test script unexpectedly executed."
        )

    if not violations:
        raise RuntimeError(
            "CSP CHECK FAILED: No violation details were recorded."
        )

    print("[PASS] Inline script was blocked.")
    print("[PASS] CSP violation event captured:")
    for violation in violations:
        print("       ", violation)

    print("[PASS] CSP policy confirmed.")


try:
    print("\n===== ANDROID BACK NAVIGATION + CSP TEST =====")

    # STEP 1: Create Appium session.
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

    # STEP 2: Open PAGE 1.
    print("[2/5] Opening starting page...")

    driver.get(START_URL)

    contexts = driver.contexts
    print("Available contexts:", contexts)

    web_context = next(
        (context for context in contexts
         if context.startswith("CHROMIUM")),
        None
    )

    if not web_context:
        raise RuntimeError("Chrome web context was not found.")

    driver.switch_to.context(web_context)

    WebDriverWait(driver, 20).until(
        lambda d: d.find_element(
            By.CSS_SELECTOR, "#page-marker"
        ).text.strip() == "PAGE 1"
    )

    print("[PASS] PAGE 1 loaded:", driver.current_url)

    # CSP CHECK A: Before navigating away from PAGE 1.
    check_csp(driver, "BEFORE NAVIGATION")

    # STEP 3: Navigate to PAGE 2.
    print("\n[3/5] Tapping link to PAGE 2...")

    link = WebDriverWait(driver, 15).until(
        EC.element_to_be_clickable(
            (By.CSS_SELECTOR, "a#go-page-2")
        )
    )

    link.click()

    WebDriverWait(driver, 20).until(
        lambda d: page_path(d.current_url) == PAGE2_PATH
    )

    WebDriverWait(driver, 10).until(
        lambda d: d.find_element(
            By.CSS_SELECTOR, "#page-marker"
        ).text.strip() == "PAGE 2"
    )

    print("[PASS] Navigated to PAGE 2:", driver.current_url)

    driver.save_screenshot("back_demo_page2.png")

    # STEP 4: Send Android BACK key.
    print("\n[4/5] Sending native Android BACK key through ADB...")

    subprocess.run(
        ["adb", "-s", UDID, "shell", "input", "keyevent", "4"],
        check=True,
        timeout=10
    )

    # Wait for Chrome to return to PAGE 1.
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

    # Confirm PAGE 1's DOM content.
    WebDriverWait(driver, 10).until(
        lambda d: d.find_element(
            By.CSS_SELECTOR, "#page-marker"
        ).text.strip() == "PAGE 1"
    )

    print("[PASS] Returned to PAGE 1:", driver.current_url)

    driver.save_screenshot("back_demo_page1.png")

    # CSP CHECK B: After returning to PAGE 1.
    check_csp(driver, "AFTER BACK NAVIGATION")

    # STEP 5: Report success.
    print("\n===== TEST PASSED =====")
    print("PAGE 1 + CSP CHECK")
    print("       -> PAGE 2")
    print("       -> ANDROID BACK")
    print("       -> PAGE 1 + CSP CHECK")

    print("\nScreenshots saved:")
    print("  back_demo_page2.png")
    print("  back_demo_page1.png")

except Exception as error:
    print("\n===== TEST FAILED =====")
    print(type(error).__name__ + ":", error)

    if driver:
        try:
            driver.save_screenshot("back_demo_failure.png")
            print("Failure screenshot saved: back_demo_failure.png")
        except Exception:
            pass

    sys.exit(1)

finally:
    if driver:
        driver.quit()
        print("Appium session closed.")
