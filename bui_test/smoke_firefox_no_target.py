"""Controlled removal of an upstream-existing target attribute; not an upstream reproduction."""
import json
import re
import time
import uuid
import hashlib
import traceback
import urllib.request
import xml.etree.ElementTree as ET
from smoke_firefox_blob import (LabConfig, PROJECT_ROOT, ORIGINAL_ROOT, parse_scenario,
    _new_result, _host_url, _events, create_firefox_driver, Recorder,
    native_snapshot, center, adb, document, dump, blob_csp_evidence)


def main():
    config = LabConfig.load()
    run_id = str(uuid.uuid4())
    bundle = PROJECT_ROOT / "results/firefox" / ("no_target_" + run_id)
    bundle.mkdir(parents=True)
    print("ARTIFACTS", bundle, flush=True)
    case = parse_scenario(ORIGINAL_ROOT / "scenarios/blob/2479_DEPTH1.json", "blob", PROJECT_ROOT)
    result = {"status": "ERROR", "classification": "CONTROLLED_NO_TARGET_VARIANT_OF_MOBILE_FIXTURE",
              "case_id": case.case_id, "csp": case.csp, "trials": {},
              "deviations": ["Remove target attribute present upstream", "Existing HTTP origin/collector rewrites", "Existing mobile execution marker"]}
    driver = recorder = None
    try:
        url = _new_result(case, config, run_id, 1).adapted_url + "&firefox_no_target=1"
        with urllib.request.urlopen(_host_url(url, config), timeout=10) as response:
            body = response.read()
            headers = dict(response.headers)
            assert response.headers.get("Content-Security-Policy") == case.csp
        assert b'target="_blank"' not in body
        (bundle / "served.html").write_bytes(body)
        dump(bundle / "response_headers.json", headers)
        result.update(url=url, served_sha256=hashlib.sha256(body).hexdigest())
        driver = create_firefox_driver(config.appium_url, config.device, bidi=True)
        recorder = Recorder(driver)
        result.update(session_id=driver.session_id, capabilities=driver.capabilities)
        for mode in ("ordinary_tap", "long_press"):
            driver.get(url)
            for _ in range(40):
                link = driver.find_element("css selector", "#a1")
                href = link.get_attribute("href")
                if href.startswith("blob:"):
                    break
                time.sleep(.25)
            assert href.startswith("blob:") and not link.get_attribute("target")
            before = document(driver)
            handles = list(driver.window_handles)
            events_before = _events(config, run_id, case.case_id)
            xml = native_snapshot(config.device, bundle, mode + "_before")
            anchors = [n for n in ET.fromstring(xml).iter() if n.get("resource-id") == "a1" and n.get("clickable") == "true"]
            assert len(anchors) == 1
            x, y = center(anchors[0])
            recorder.drain()
            recorder.events.clear()
            trial = {"before": before, "href": href, "anchor": driver.execute_script("return arguments[0].outerHTML", link), "handles_before": handles,
                     "gesture": {"x": x, "y": y}}
            result["trials"][mode] = trial
            if mode == "ordinary_tap":
                adb(config.device, "shell", "input", "tap", str(x), str(y))
                time.sleep(2)
                post = document(driver)
                contexts = recorder.call("browsingContext.getTree", {})
                events = list(recorder.drain())
                after = _events(config, run_id, case.case_id)
                old_ids = {e["id"] for e in events_before}
                reports = [e for e in after if e["id"] not in old_ids and e.get("event_type") == "report"]
                request_url = re.search(r"fetch\('([^']+)'\)", post["scripts"][0]["text"]).group(1)
                blocks = blob_csp_evidence(events, contexts, href, request_url)
                trial.update(post=post, handles_after=driver.window_handles, contexts=contexts,
                             bidi_events=events, collector_before=events_before, collector_after=after,
                             reports=reports, blocks=blocks,
                             oracle="CONSISTENT" if post["url"] == href and post["script_executed"] and blocks and not reports else "INCONCLUSIVE")
                native_snapshot(config.device, bundle, mode + "_after")
            else:
                adb(config.device, "shell", "input", "touchscreen", "swipe", str(x), str(y), str(x), str(y), "1500")
                xml = native_snapshot(config.device, bundle, mode + "_menu")
                labels = [n.get("text") for n in ET.fromstring(xml).iter() if n.get("text")]
                trial.update(menu_labels=labels, requested_action_available=any(label in {"Open link in new tab", "Open in new tab"} for label in labels),
                             handles_after=driver.window_handles)
        result["status"] = "OBSERVED"
    except Exception:
        result["error"] = traceback.format_exc()
    finally:
        if recorder:
            recorder.close()
        if driver:
            driver.quit()
            result["session_closed"] = True
        dump(bundle / "result.json", result)
    print(json.dumps({"status": result["status"], "artifact_bundle": str(bundle)}), flush=True)
    return 0 if result["status"] == "OBSERVED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
