"""Isolated console/CSP telemetry control; never a BUIzz trial."""
import json
import uuid
import traceback
from smoke_firefox_android import dump, PROJECT_ROOT, LabConfig, create_firefox_driver
from firefox_bidi import Recorder


def main():
    bundle = PROJECT_ROOT / "results/firefox" / ("bidi_" + str(uuid.uuid4()))
    bundle.mkdir(parents=True)
    print("ARTIFACTS", bundle, flush=True)
    result = {"status": "ERROR", "record_type": "TELEMETRY_CONTROL"}
    driver = recorder = None
    try:
        config = LabConfig.load()
        driver = create_firefox_driver(config.appium_url, config.device, bidi=True)
        result.update(session_id=driver.session_id, capabilities=driver.capabilities)
        recorder = Recorder(driver)
        marker = "FIREFOX_BIDI_" + str(uuid.uuid4())
        driver.get(config.emulator_base_url + "/smoke/target")
        driver.execute_script("console.log(arguments[0])", marker)
        result["marker"] = marker
        assert any(marker in str(e) for e in recorder.drain())
        # Separate diagnostic document, with its own disclosed meta CSP.
        html = """<meta http-equiv="Content-Security-Policy" content="script-src 'nonce-123'; connect-src 'none'">
        <script nonce=123>window.violations=[];document.addEventListener('securitypolicyviolation',e=>violations.push({effectiveDirective:e.effectiveDirective,blockedURI:e.blockedURI,disposition:e.disposition,originalPolicy:e.originalPolicy,sourceFile:e.sourceFile}));fetch('http://10.0.2.2:8765/report/report?diagnostic=bidi-control').catch(()=>{});</script>"""
        (bundle / "diagnostic.html").write_text(html, encoding="utf-8")
        from urllib.parse import quote
        driver.get("data:text/html," + quote(html))
        import time
        time.sleep(1)
        result["violations"] = driver.execute_script("return window.violations")
        result["events"] = recorder.drain()
        result["csp_console_messages"] = [e for e in result["events"] if "connect-src" in str(e)]
        result["status"] = "PASS"
    except Exception:
        result["error"] = traceback.format_exc()
    finally:
        if recorder:
            result["events"] = recorder.events
            recorder.close()
        if driver:
            driver.quit()
            result["session_closed"] = True
        dump(bundle / "result.json", result)
    print(json.dumps({k:v for k,v in result.items() if k not in {"capabilities", "events"}}), flush=True)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
