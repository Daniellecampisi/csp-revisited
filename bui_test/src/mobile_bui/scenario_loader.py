from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlparse

from .models import ActionSupport, ScenarioAction, ScenarioCase


_TEMPLATE_RE = re.compile(r"^sep_\d+$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def classify_action(action: dict[str, Any], source_set: str) -> tuple[ActionSupport, str | None, str]:
    action_type = str(action.get("type", ""))
    interaction = action.get("interaction") or {}
    title = str(interaction.get("title", ""))
    selector = str(action.get("tag", ""))
    if not title or not selector:
        return ActionSupport.INVALID_SOURCE, None, "Missing action title or target selector."
    # This loader classifies Android Chrome adaptations of imported BUIzz cases.
    if source_set == "blob" and action_type == "mouse" and title == "Open link in new tab":
        return (
            ActionSupport.UNSUPPORTED,
            None,
            "Android Chrome does not expose Open in new tab for blob: links; the published BUIzz blob drag-and-drop trigger is a distinct interaction.",
        )
    if action_type == "mouse" and title == "Open link in new tab":
        return (
            ActionSupport.IMPLEMENTED,
            "android_chrome_native_long_press_open_in_new_tab",
            "Exact Android Chrome menu label and new-handle creation are verified at runtime.",
        )
    if action_type == "click" and title == "Left click":
        return ActionSupport.IMPLEMENTED, "web_element_tap", "Direct tap preserves current-tab activation semantics."
    if action_type == "click" and title == "Middle click":
        return (
            ActionSupport.CANDIDATE_EQUIVALENT_NEEDS_VALIDATION,
            None,
            "Desktop middle-click/background-tab semantics are not silently mapped to Android Open in new tab.",
        )
    return ActionSupport.UNSUPPORTED, None, "No validated Android semantic equivalent is implemented."


def parse_scenario(path: Path, source_set: str, source_root: Path | None = None) -> ScenarioCase:
    raw_bytes = path.read_bytes()
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Invalid strict JSON in {path}: {error}") from error

    corpus = data.get("corpus")
    browser = data.get("browser")
    actions_raw = data.get("useraction")
    if not isinstance(corpus, str) or not isinstance(browser, str) or not isinstance(actions_raw, list):
        raise ValueError(f"Scenario lacks browser, corpus, or useraction list: {path}")

    parsed_url = urlparse(corpus)
    template_id = Path(parsed_url.path).name
    if not _TEMPLATE_RE.match(template_id):
        raise ValueError(f"Invalid or missing sep_N template identifier in {path}: {template_id!r}")
    query = parse_qs(parsed_url.query, keep_blank_values=True, strict_parsing=False)
    csp_values = query.get("csp", [])
    if len(csp_values) != 1 or not csp_values[0]:
        raise ValueError(f"Scenario must contain exactly one non-empty csp query value: {path}")

    actions: list[ScenarioAction] = []
    for raw_action in actions_raw:
        if not isinstance(raw_action, dict):
            raise ValueError(f"Scenario action is not an object: {path}")
        support, mapping, note = classify_action(raw_action, source_set)
        interaction = raw_action.get("interaction") or {}
        actions.append(
            ScenarioAction(
                action_type=str(raw_action.get("type", "")),
                selector=str(raw_action.get("tag", "")),
                title=str(interaction.get("title", "")),
                interaction_num=interaction.get("num"),
                support=support,
                android_mapping=mapping,
                equivalence_note=note,
            )
        )
    if not actions:
        raise ValueError(f"Scenario contains no actions: {path}")

    relative = path.relative_to(source_root).as_posix() if source_root else path.as_posix()
    return ScenarioCase(
        case_id=path.stem,
        source_set=source_set,
        source_browser=browser,
        source_path=relative,
        original_corpus_url=corpus,
        template_id=template_id,
        csp=csp_values[0],
        actions=actions,
        raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


def load_scenarios(blob_dir: Path, data_dir: Path, source_root: Path | None = None) -> list[ScenarioCase]:
    cases: list[ScenarioCase] = []
    for source_set, directory in (("blob", blob_dir), ("data", data_dir)):
        for path in sorted(directory.glob("*.json")):
            cases.append(parse_scenario(path, source_set, source_root))
    return cases


def find_case(cases: Iterable[ScenarioCase], case_id: str) -> ScenarioCase:
    matches = [case for case in cases if case.case_id == Path(case_id).stem]
    if len(matches) != 1:
        raise KeyError(f"Expected one scenario for {case_id!r}; found {len(matches)}")
    return matches[0]
