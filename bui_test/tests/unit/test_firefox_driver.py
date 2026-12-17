import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from mobile_bui.firefox_driver import create_firefox_driver, firefox_capabilities


class FirefoxDriverTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {"BUI_TEST_GECKODRIVER_EXE": ""})
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_android_target_and_onboarding_intent(self):
        with patch("mobile_bui.firefox_driver.platform.system", return_value="Windows"):
            caps = firefox_capabilities("emulator-5554")
        self.assertEqual("Windows", caps["platformName"])
        self.assertEqual("Gecko", caps["appium:automationName"])
        self.assertEqual("firefox", caps["browserName"])
        options = caps["moz:firefoxOptions"]
        self.assertEqual("org.mozilla.firefox", options["androidPackage"])
        self.assertEqual("emulator-5554", options["androidDeviceSerial"])
        self.assertEqual(["-a", "android.intent.action.VIEW", "-d", "about:blank",
                          "--ez", "automationtest", "true"], options["androidIntentArguments"])
        self.assertNotIn("goog:chromeOptions", caps)
        self.assertNotIn("appium:geckodriverExecutable", caps)

    def test_custom_executable_is_validated_and_forwarded(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "geckodriver.exe"
            executable.touch()
            with patch.dict(os.environ, {"BUI_TEST_GECKODRIVER_EXE": str(executable)}):
                with patch("mobile_bui.firefox_driver.webdriver.Remote") as remote:
                    create_firefox_driver("http://127.0.0.1:4723")
            caps = remote.call_args.kwargs["options"].to_capabilities()
            self.assertEqual(str(executable.resolve()), caps["appium:geckodriverExecutable"])
            self.assertNotIn("appium:noReset", caps)

    def test_missing_custom_executable_prevents_session_request(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"BUI_TEST_GECKODRIVER_EXE": str(Path(directory) / "missing.exe")}):
                with patch("mobile_bui.firefox_driver.webdriver.Remote") as remote:
                    with self.assertRaises(FileNotFoundError):
                        create_firefox_driver("http://127.0.0.1:4723")
            remote.assert_not_called()

    def test_session_receives_selected_device(self):
        with patch("mobile_bui.firefox_driver.webdriver.Remote") as remote:
            create_firefox_driver("http://127.0.0.1:4723", "test-device")
        caps = remote.call_args.kwargs["options"].to_capabilities()
        self.assertEqual("test-device", caps["moz:firefoxOptions"]["androidDeviceSerial"])
        self.assertEqual(("http://127.0.0.1:4723",), remote.call_args.args)

    def test_bidi_is_opt_in(self):
        self.assertNotIn("webSocketUrl", firefox_capabilities())
        self.assertTrue(firefox_capabilities(bidi=True)["webSocketUrl"])


if __name__ == "__main__":
    unittest.main()
