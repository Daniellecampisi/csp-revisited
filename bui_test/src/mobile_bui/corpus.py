from __future__ import annotations

import csv
import hashlib
import json
import shutil
import subprocess
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT
from .scenario_loader import load_scenarios, sha256_file


UPSTREAM_REPOSITORY = "https://github.com/WebSec-Lab/BUIzz"
EXPECTED_COMMIT = "4d573c437f0ca88824b9a15af66255ad147a5f49"
ORIGINAL_ROOT = PROJECT_ROOT / "corpus" / "upstream_original"
ADAPTED_ROOT = PROJECT_ROOT / "corpus" / "adapted"
MANIFEST_PATH = PROJECT_ROOT / "corpus" / "manifest.json"
CATALOGUE_JSON = ADAPTED_ROOT / "scenario_catalogue.json"
CATALOGUE_CSV = ADAPTED_ROOT / "scenario_catalogue.csv"
REWRITE_MANIFEST = ADAPTED_ROOT / "url_rewrites.json"


SERVER_SUPPORT_FILES = (
    "server/csp/backend/routes/render.py",
    "server/csp/backend/routes/report.py",
    "server/csp/backend/routes/static.py",
    "server/csp/backend/static/js/static.js",
    "server/csp/backend/app.py",
    "server/csp/docker-compose.yml",
    "server/csp/nginx/nginx.conf",
)

REFERENCE_SOURCE_FILES = (
    "README.md",
    "example/README.md",
    "setup.ps1",
    "certs.ps1",
    "example/mini_scenario.py",
    "example/scenario_base_line.py",
    "base_line.py",
    "fuzzer/fuzzer.py",
    "fuzzer/lib/userinteraction.py",
    "fuzzer/lib/core_chrome.py",
    "analyzer.py",
    "deduping.py",
    "fuzzerV2/README.md",
    "fuzzerV2/fuzzer.py",
    "fuzzerV2/lib/userinteraction.py",
    "fuzzerV2/lib/core_chrome.py",
)


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _git(upstream: Path, *args: str) -> str:
    command = ["git", "-c", f"safe.directory={upstream.as_posix()}", "-C", str(upstream), *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def inventory_upstream(upstream: Path) -> dict[str, Any]:
    upstream = upstream.resolve()
    html = sorted((upstream / "server/csp/backend/templates/output").glob("sep_*.html"))
    blob = sorted((upstream / "example/csp_split_blob/brave/csp1").glob("*.json"))
    data = sorted((upstream / "example/csp_split_data/scenario/brave/csp1").glob("*.json"))
    lists_dir = upstream / "fuzzer/test_list/csp"
    standard = sorted(path for path in lists_dir.glob("csp-test-list-*.txt") if "need-mouse" not in path.name)
    need_mouse = sorted(lists_dir.glob("csp-test-list-need-mouse-*.txt"))
    return {
        "upstream": str(upstream),
        "repository": UPSTREAM_REPOSITORY,
        "head": _git(upstream, "rev-parse", "HEAD"),
        "git_status_short": _git(upstream, "status", "--short"),
        "counts": {
            "html_templates": len(html),
            "blob_scenarios": len(blob),
            "data_scenarios": len(data),
            "standard_test_lists": len(standard),
            "need_mouse_test_lists": len(need_mouse),
            "server_support_files": len(SERVER_SUPPORT_FILES),
            "reference_source_files": len(REFERENCE_SOURCE_FILES),
        },
        "fuzzer_v2_assessment": (
            "fuzzerV2 replaces Playwright browser control with desktop Selenium, but retains "
            "pyautogui/pywinauto OS interaction, Windows coordinates, desktop profiles, and MySQL. "
            "It does not supersede the Android Appium implementation."
        ),
    }


def _copy_entry(upstream: Path, relative: str, destination: Path, category: str) -> dict[str, Any]:
    source = upstream / Path(relative)
    if not source.is_file():
        raise FileNotFoundError(f"Required upstream file is missing: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    source_hash = sha256_file(source)
    destination_hash = sha256_file(destination)
    if source_hash != destination_hash:
        raise RuntimeError(f"Copy hash mismatch: {source} -> {destination}")
    return {
        "category": category,
        "upstream_path": relative.replace("\\", "/"),
        "local_path": destination.relative_to(PROJECT_ROOT).as_posix(),
        "sha256": source_hash,
        "byte_identical": True,
        "modified": False,
    }


def _catalogue_rows(cases: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for case in cases:
        for index, action in enumerate(case.actions):
            row = {
                "case_id": case.case_id,
                "source_set": case.source_set,
                "source_browser": case.source_browser,
                "tested_browser": "Android Chrome",
                "source_path": case.source_path,
                "scenario_sha256": case.raw_sha256,
                "original_corpus_url": case.original_corpus_url,
                "template_id": case.template_id,
                "csp": case.csp,
                "action_index": index,
                "action_type": action.action_type,
                "selector": action.selector,
                "interaction_title": action.title,
                "interaction_num": action.interaction_num,
                "android_support": action.support.value,
                "android_mapping": action.android_mapping,
                "equivalence_note": action.equivalence_note,
            }
            rows.append(row)
    return rows


def _write_catalogue(cases: list[Any]) -> None:
    rows = _catalogue_rows(cases)
    CATALOGUE_JSON.parent.mkdir(parents=True, exist_ok=True)
    CATALOGUE_JSON.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    fieldnames = list(rows[0]) if rows else []
    with CATALOGUE_CSV.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            normalized = dict(row)
            if isinstance(normalized["interaction_num"], list):
                normalized["interaction_num"] = "+".join(str(value) for value in normalized["interaction_num"])
            writer.writerow(normalized)


def _make_adaptations() -> list[dict[str, Any]]:
    adaptations: list[dict[str, Any]] = []
    report_original = "https://attacker.com/report/report"
    report_adapted = "http://10.0.2.2:8765/report/report"
    for template_id in ("sep_134", "sep_100", "sep_101", "sep_102"):
        source = ORIGINAL_ROOT / "html" / f"{template_id}.html"
        original = source.read_bytes()
        text = original.decode("utf-8")
        transformations = [
            {
                "type": "origin_rewrite",
                "from": report_original,
                "to": report_adapted,
                "rationale": "Route execution evidence to the host collector reachable from the Android emulator.",
                "fidelity_effect": "Changes HTTPS attacker.com to HTTP 10.0.2.2:8765 (scheme and origin). Pipeline validation only.",
            }
        ]
        text = text.replace(report_original, report_adapted)
        if template_id == "sep_134":
            marker = "fetch('http://10.0.2.2:8765/report/report')"
            replacement = "document.documentElement.dataset.mobileBuiScriptExecuted='true';" + marker
            if marker not in text:
                raise RuntimeError("Expected sep_134 fetch payload was not found for adaptation")
            text = text.replace(marker, replacement, 1)
            transformations.append(
                {
                    "type": "execution_sentinel",
                    "description": "Set data-mobile-bui-script-executed before the original fetch side effect.",
                    "rationale": "Distinguishes nonce-script execution from connect-src blocking.",
                    "fidelity_effect": "Adds a DOM-only observation statement to the blob payload; CSP and interaction remain unchanged.",
                }
            )
        if template_id == "sep_100":
            marker = "<script>window.location='http://10.0.2.2:8765/report/report'"
            replacement = "<script>document.documentElement.dataset.mobileBuiScriptExecuted='true';window.location='http://10.0.2.2:8765/report/report'"
            if marker not in text:
                raise RuntimeError("Expected sep_100 data payload was not found for adaptation")
            text = text.replace(marker, replacement, 1)
            transformations.append(
                {
                    "type": "execution_sentinel",
                    "description": "Set data-mobile-bui-script-executed before the report navigation.",
                    "rationale": "Distinguishes data script execution from blocked script execution.",
                    "fidelity_effect": "Adds a DOM-only observation statement to the data payload; CSP and interaction remain unchanged.",
                }
            )
        adapted = text.encode("utf-8")
        destination = ADAPTED_ROOT / "html" / f"{template_id}.html"
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(adapted)
        adaptations.append(
            {
                "template_id": template_id,
                "source_path": source.relative_to(PROJECT_ROOT).as_posix(),
                "adapted_path": destination.relative_to(PROJECT_ROOT).as_posix(),
                "source_sha256": _sha256_bytes(original),
                "adapted_sha256": _sha256_bytes(adapted),
                "byte_identical": False,
                "transformations": transformations,
            }
        )
    REWRITE_MANIFEST.write_text(json.dumps(adaptations, indent=2) + "\n", encoding="utf-8")
    return adaptations


def import_corpus(upstream: Path) -> dict[str, Any]:
    upstream = upstream.resolve()
    inventory = inventory_upstream(upstream)
    if inventory["head"] != EXPECTED_COMMIT:
        raise RuntimeError(f"Unexpected BUIzz HEAD: {inventory['head']} (expected {EXPECTED_COMMIT})")
    if inventory["git_status_short"]:
        raise RuntimeError("BUIzz working tree is not clean; refusing to import from a modified source clone")

    entries: list[dict[str, Any]] = []
    html_dir = upstream / "server/csp/backend/templates/output"
    for source in sorted(html_dir.glob("sep_*.html")):
        relative = source.relative_to(upstream).as_posix()
        entries.append(_copy_entry(upstream, relative, ORIGINAL_ROOT / "html" / source.name, "html_template"))

    scenario_sets = (
        ("blob", upstream / "example/csp_split_blob/brave/csp1"),
        ("data", upstream / "example/csp_split_data/scenario/brave/csp1"),
    )
    for source_set, directory in scenario_sets:
        for source in sorted(directory.glob("*.json")):
            relative = source.relative_to(upstream).as_posix()
            entries.append(
                _copy_entry(upstream, relative, ORIGINAL_ROOT / "scenarios" / source_set / source.name, f"{source_set}_scenario")
            )

    lists_dir = upstream / "fuzzer/test_list/csp"
    test_lists = sorted(path for path in lists_dir.glob("csp-test-list-*.txt"))
    for source in test_lists:
        relative = source.relative_to(upstream).as_posix()
        entries.append(_copy_entry(upstream, relative, ORIGINAL_ROOT / "csp_test_lists" / source.name, "csp_test_list"))

    entries.append(
        _copy_entry(
            upstream,
            "fuzzer/browser_interaction/chrome.json",
            ORIGINAL_ROOT / "browser_interaction" / "chrome.json",
            "browser_interaction",
        )
    )
    for relative in SERVER_SUPPORT_FILES:
        entries.append(_copy_entry(upstream, relative, ORIGINAL_ROOT / "server_support" / Path(relative), "server_support"))
    for relative in REFERENCE_SOURCE_FILES:
        entries.append(_copy_entry(upstream, relative, ORIGINAL_ROOT / "reference_sources" / Path(relative), "reference_source"))

    cases = load_scenarios(
        ORIGINAL_ROOT / "scenarios" / "blob",
        ORIGINAL_ROOT / "scenarios" / "data",
        source_root=PROJECT_ROOT,
    )
    _write_catalogue(cases)
    adaptations = _make_adaptations()
    manifest = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "upstream_repository": UPSTREAM_REPOSITORY,
        "upstream_commit": inventory["head"],
        "upstream_clone": str(upstream),
        "upstream_clean_at_import": True,
        "counts": inventory["counts"],
        "copied_file_count": len(entries),
        "entries": entries,
        "adaptations": adaptations,
        "fuzzer_v2_assessment": inventory["fuzzer_v2_assessment"],
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def validate_corpus() -> dict[str, Any]:
    if not MANIFEST_PATH.exists():
        raise FileNotFoundError("Corpus manifest is missing; run import-corpus first")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    mismatches: list[str] = []
    for entry in manifest.get("entries", []):
        path = PROJECT_ROOT / entry["local_path"]
        if not path.is_file():
            mismatches.append(f"missing:{entry['local_path']}")
        elif sha256_file(path) != entry["sha256"]:
            mismatches.append(f"hash:{entry['local_path']}")
    for adaptation in manifest.get("adaptations", []):
        path = PROJECT_ROOT / adaptation["adapted_path"]
        if not path.is_file():
            mismatches.append(f"missing:{adaptation['adapted_path']}")
        elif sha256_file(path) != adaptation["adapted_sha256"]:
            mismatches.append(f"hash:{adaptation['adapted_path']}")
    cases = load_scenarios(
        ORIGINAL_ROOT / "scenarios" / "blob",
        ORIGINAL_ROOT / "scenarios" / "data",
        source_root=PROJECT_ROOT,
    )
    observed = {
        "html_templates": len(list((ORIGINAL_ROOT / "html").glob("sep_*.html"))),
        "blob_scenarios": len(list((ORIGINAL_ROOT / "scenarios/blob").glob("*.json"))),
        "data_scenarios": len(list((ORIGINAL_ROOT / "scenarios/data").glob("*.json"))),
        "standard_test_lists": len([p for p in (ORIGINAL_ROOT / "csp_test_lists").glob("csp-test-list-*.txt") if "need-mouse" not in p.name]),
        "need_mouse_test_lists": len(list((ORIGINAL_ROOT / "csp_test_lists").glob("csp-test-list-need-mouse-*.txt"))),
        "parsed_scenarios": len(cases),
    }
    expected = {
        "html_templates": 500,
        "blob_scenarios": 21,
        "data_scenarios": 21,
        "standard_test_lists": 21,
        "need_mouse_test_lists": 21,
        "parsed_scenarios": 42,
    }
    count_errors = {key: {"expected": value, "observed": observed[key]} for key, value in expected.items() if observed[key] != value}
    return {
        "valid": not mismatches and not count_errors,
        "hash_mismatches": mismatches,
        "count_errors": count_errors,
        "counts": observed,
        "manifest_entries": len(manifest.get("entries", [])),
        "upstream_commit": manifest.get("upstream_commit"),
    }
