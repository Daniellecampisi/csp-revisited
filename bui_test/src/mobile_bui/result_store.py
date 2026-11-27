from __future__ import annotations

import csv
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT
from .models import TrialResult


DEFAULT_DB = PROJECT_ROOT / "results" / "mobile_bui.sqlite3"
DEFAULT_JSONL = PROJECT_ROOT / "results" / "raw" / "trials.jsonl"


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS trials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            trial INTEGER NOT NULL,
            case_id TEXT NOT NULL,
            source_set TEXT NOT NULL,
            execution_status TEXT NOT NULL,
            oracle_status TEXT NOT NULL,
            reason TEXT NOT NULL,
            payload_json TEXT NOT NULL
        )
        """
    )
    connection.commit()
    return connection


def append_result(result: TrialResult, db_path: Path = DEFAULT_DB, jsonl_path: Path = DEFAULT_JSONL) -> None:
    payload = result.to_dict()
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    per_trial = jsonl_path.parent / f"{result.run_id}_{result.case_id}_trial{result.trial}.json"
    # Reserve the immutable record before modifying either append-only index.
    # Existing historical names are retained; new modes use fresh run UUIDs.
    with per_trial.open("x", encoding="utf-8") as target:
        target.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    with closing(_connect(db_path)) as connection:
        with connection:
            connection.execute(
                """
                INSERT INTO trials (
                    run_id, timestamp_utc, trial, case_id, source_set,
                    execution_status, oracle_status, reason, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.run_id,
                    result.timestamp_utc,
                    result.trial,
                    result.case_id,
                    result.source_set,
                    result.execution_status.value,
                    result.oracle_status.value,
                    result.reason,
                    serialized,
                ),
            )
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    with jsonl_path.open("a", encoding="utf-8") as target:
        target.write(serialized + "\n")


def export_results(output: Path | None = None, db_path: Path = DEFAULT_DB) -> Path:
    destination = output or PROJECT_ROOT / "results" / "processed" / "trials.csv"
    destination.parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(db_path)) as connection:
        rows = connection.execute("SELECT payload_json FROM trials ORDER BY id").fetchall()
    payloads: list[dict[str, Any]] = [json.loads(row[0]) for row in rows]
    fields = [
        "run_id", "timestamp_utc", "trial", "case_id", "source_set", "source_browser", "tested_browser",
        "interaction_source_title", "android_mapping", "navigation_success", "new_tab_count", "resulting_url",
        "resulting_scheme", "script_executed", "report_request_received", "oracle_status", "execution_status",
        "reason", "adapted_url", "csp",
    ]
    with destination.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(payloads)
    return destination
