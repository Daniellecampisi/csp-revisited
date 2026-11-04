
from appium import webdriver
from appium.options.android import UiAutomator2Options

from selenium.webdriver.support.ui import WebDriverWait


APPIUM_SERVER = "http://127.0.0.1:4723"
TEST_URL = "http://10.0.2.2:8080/"

driver = None

try:
    options = UiAutomator2Options()

    options.platform_name = "Android"
    options.automation_name = "UiAutomator2"

    options.device_name = "emulator-5554"
    options.udid = "emulator-5554"

    options.browser_name = "Chrome"
    options.no_reset = True

    options.set_capability("adbExecTimeout", 60000)
    options.set_capability(
        "uiautomator2ServerLaunchTimeout", 60000
    )

    # Pass Chrome startup arguments through Appium.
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

    # Include detailed ChromeDriver output in Appium logs.
    options.set_capability("showChromedriverLog", True)

    print("Creating Appium Chrome session...")

    driver = webdriver.Remote(
        command_executor=APPIUM_SERVER,
        options=options
    )

    print("\nSUCCESS: SESSION CREATED")
    print("Session ID:", driver.session_id)

    driver.set_page_load_timeout(30)

    print("\nNavigating to:", TEST_URL)

    driver.get(TEST_URL)

    WebDriverWait(driver, 20).until(
        lambda d: d.execute_script(
            "return document.readyState"
        ) == "complete"
    )

    print("\nBrowser URL:", driver.current_url)
    print("Browser title:", driver.title)

    print("\nCHROME AUTOMATION SUCCESSFUL!")

    input("\nPress ENTER to close the browser session...")

except Exception as error:
    print("\nCHROME AUTOMATION FAILED")
    print("Exception:", type(error).__name__)
    print("Details:", str(error))
    raise

finally:
    if driver:
        try:
            driver.quit()
            print("Appium session closed.")
        except Exception as error:
            print("Session cleanup:", error)
