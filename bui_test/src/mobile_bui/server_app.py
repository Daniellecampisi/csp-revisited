from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from urllib.parse import urlencode
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, make_response, request

from .config import PROJECT_ROOT


_TEMPLATE_RE = re.compile(r"^sep_\d+$")
DEFAULT_EVENT_DB = PROJECT_ROOT / "results" / "mobile_bui.sqlite3"


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS server_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_utc TEXT NOT NULL,
            event_type TEXT NOT NULL,
            run_id TEXT,
            case_id TEXT,
            method TEXT NOT NULL,
            request_path TEXT NOT NULL,
            query_json TEXT NOT NULL,
            headers_json TEXT NOT NULL,
            body_text TEXT
        )
        """
    )
    connection.commit()
    return connection


def _safe_headers() -> dict[str, str]:
    allowed = ("User-Agent", "Origin", "Referer", "Content-Type", "Sec-Fetch-Site", "Sec-Fetch-Mode")
    return {name: request.headers[name] for name in allowed if name in request.headers}


def create_app(event_db: Path | str = DEFAULT_EVENT_DB) -> Flask:
    app = Flask(__name__)
    db_path = Path(event_db)

    def record_event(event_type: str, *, details: dict | None = None) -> int:
        query = {key: request.args.getlist(key) for key in request.args}
        body = request.get_data(cache=True, as_text=True)[:10000]
        if details is not None:
            body = json.dumps(details, sort_keys=True)
        with closing(_connect(db_path)) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO server_events (
                        timestamp_utc, event_type, run_id, case_id, method,
                        request_path, query_json, headers_json, body_text
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        datetime.now(timezone.utc).isoformat(),
                        event_type,
                        request.args.get("run_id"),
                        request.args.get("case_id") or request.args.get("scenario_id"),
                        request.method,
                        request.path,
                        json.dumps(query, sort_keys=True),
                        json.dumps(_safe_headers(), sort_keys=True),
                        body,
                    ),
                )
                return int(cursor.lastrowid)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "event_db": str(db_path)})

    @app.get("/render/<template_id>")
    def render_template_id(template_id: str):
        if not _TEMPLATE_RE.fullmatch(template_id):
            return make_response("invalid template identifier", 400)
        csp = request.args.get("csp")
        if not csp:
            return make_response("missing csp query parameter", 400)
        original = PROJECT_ROOT / "corpus" / "upstream_original" / "html" / f"{template_id}.html"
        adapted = PROJECT_ROOT / "corpus" / "adapted" / "html" / f"{template_id}.html"
        selected = adapted if request.args.get("adapt") == "mobile" and adapted.is_file() else original
        if not selected.is_file():
            return make_response("template not found", 404)
        event_id = record_event("render")
        body = selected.read_text(encoding="utf-8")
        if request.args.get("firefox_no_target") == "1":
            if template_id != "sep_134" or body.count(' target="_blank"') != 1:
                return make_response("no-target control requires the known sep_134 anchor", 400)
            body = body.replace(' target="_blank"', "", 1)
        tracking = urlencode(
            {
                key: value
                for key, value in {
                    "run_id": request.args.get("run_id"),
                    "case_id": request.args.get("case_id") or request.args.get("scenario_id"),
                    "bf": request.args.get("bf"),
                }.items()
                if value
            }
        )
        if tracking:
            body = re.sub(
                r"http://10\.0\.2\.2:8765/report/report(?!\?)",
                lambda match: f"{match.group(0)}?{tracking}",
                body,
            )
        response = make_response(body)
        response.headers["Content-Type"] = "text/html; charset=utf-8"
        response.headers["Content-Security-Policy"] = csp
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Mobile-BUI-Event-ID"] = str(event_id)
        response.headers["X-Mobile-BUI-Template-Variant"] = "adapted" if selected == adapted else "upstream-original"
        return response

    @app.route("/report/report", methods=["GET", "POST", "OPTIONS"])
    def report():
        if request.method == "OPTIONS":
            response = make_response("", 204)
        else:
            event_id = record_event("report")
            response = make_response(
                f"<!doctype html><html><body id='mobile-bui-report' data-event-id='{event_id}'>REPORT_RECEIVED</body></html>"
            )
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/static/static.js")
    def static_script():
        record_event("static_script")
        body = (
            "navigator.sendBeacon('/report/report?' + new URLSearchParams({"
            "run_id:new URL(location.href).searchParams.get('run_id')||'',"
            "case_id:new URL(location.href).searchParams.get('case_id')||'',leak:'fetch'}));"
        )
        return Response(body, mimetype="application/javascript")

    @app.get("/api/events")
    def events():
        clauses: list[str] = []
        values: list[Any] = []
        for column in ("run_id", "case_id", "event_type"):
            value = request.args.get(column)
            if value:
                clauses.append(f"{column} = ?")
                values.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with closing(_connect(db_path)) as connection:
            rows = connection.execute(f"SELECT * FROM server_events{where} ORDER BY id", values).fetchall()
        return jsonify([dict(row) for row in rows])

    @app.get("/smoke/new-tab")
    def smoke_new_tab():
        return (
            "<!doctype html><meta name='viewport' content='width=device-width'>"
            "<h1>Mobile BUI smoke</h1><a id='smoke-target' href='/smoke/target'>Open smoke target</a>"
        )

    @app.get("/smoke/target")
    def smoke_target():
        return "<!doctype html><h1 id='smoke-ok'>SMOKE_TARGET_OK</h1>"

    @app.errorhandler(Exception)
    def unhandled(error: Exception):
        app.logger.exception("Unhandled mobile BUI server error")
        return make_response(f"internal server error: {type(error).__name__}", 500)

    from .mobile_interactions import register_mobile_interactions
    register_mobile_interactions(app, record_event)
    return app
