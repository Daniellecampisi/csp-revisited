from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .config import PROJECT_ROOT, LabConfig
from .corpus import (
    ORIGINAL_ROOT,
    import_corpus,
    inventory_upstream,
    validate_corpus,
)
from .result_store import export_results
from .runner import run_case, smoke_new_tab
from .scenario_loader import find_case, load_scenarios
from .server_app import create_app


DEFAULT_UPSTREAM = Path(r"C:\code\4900\BUIzz")


def _cases():
    return load_scenarios(
        ORIGINAL_ROOT / "scenarios" / "blob",
        ORIGINAL_ROOT / "scenarios" / "data",
        source_root=PROJECT_ROOT,
    )


def _json(value) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Android mobile BUI + CSP research runner")
    commands = parser.add_subparsers(dest="command", required=True)

    inventory = commands.add_parser("inventory", help="Inspect the read-only BUIzz source clone")
    inventory.add_argument("--upstream", type=Path, default=DEFAULT_UPSTREAM)

    importer = commands.add_parser("import-corpus", help="Copy and hash the selected upstream corpus")
    importer.add_argument("--upstream", type=Path, default=DEFAULT_UPSTREAM)

    commands.add_parser("validate-corpus", help="Validate copied corpus counts and SHA-256 hashes")
    commands.add_parser("list-scenarios", help="List parsed scenarios and Android support classifications")

    serve = commands.add_parser("serve", help="Start the local CSP/report server")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=8765)

    smoke = commands.add_parser("smoke-new-tab", help="Run a live native new-tab interaction smoke test")
    smoke.add_argument("--device", default="emulator-5554")

    run = commands.add_parser("run", help="Run one supported BUIzz CSP scenario")
    run.add_argument("--case", required=True)
    run.add_argument("--device", default="emulator-5554")
    run.add_argument("--trials", type=int, default=1)
    run.add_argument("--attach-running", action="store_true", help="Guarded attachment to prepared running Chrome")
    run.add_argument("--interaction-mode", choices=['native', 'native-new-window', 'android-target-blank'], default='native')
    run.add_argument("--positive-control", action="store_true", help="Permissive-policy collector control; excluded from experiment counts")

    pilot = commands.add_parser("run-pilot", help="Run the supported data new-tab pilot case")
    pilot.add_argument("--device", default="emulator-5554")
    pilot.add_argument("--trials", type=int, default=1)
    pilot.add_argument("--cases", nargs="+", default=["1680_DEPTH1"])

    export = commands.add_parser("export", help="Export append-only trial results")
    export.add_argument("--format", choices=["csv"], default="csv")
    export.add_argument("--output", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "inventory":
        _json(inventory_upstream(args.upstream))
        return 0
    if args.command == "import-corpus":
        manifest = import_corpus(args.upstream)
        _json({"upstream_commit": manifest["upstream_commit"], "counts": manifest["counts"], "copied_file_count": manifest["copied_file_count"]})
        return 0
    if args.command == "validate-corpus":
        result = validate_corpus()
        _json(result)
        return 0 if result["valid"] else 1
    if args.command == "list-scenarios":
        _json(
            [
                {
                    "case_id": case.case_id,
                    "source_set": case.source_set,
                    "template_id": case.template_id,
                    "source_action": case.primary_action.title,
                    "android_support": case.primary_action.support.value,
                    "android_mapping": case.primary_action.android_mapping,
                }
                for case in _cases()
            ]
        )
        return 0
    if args.command == "serve":
        log_path = PROJECT_ROOT / "results" / "logs" / "server.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_path, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        app = create_app()
        app.logger.addHandler(handler)
        app.logger.setLevel(logging.INFO)
        app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
        return 0
    if args.command == "smoke-new-tab":
        config = LabConfig.load()
        config = LabConfig(**{**config.__dict__, "device": args.device})
        result = smoke_new_tab(config)
        _json(result)
        return 0 if result["status"] == "PASS" else 1
    if args.command in ("run", "run-pilot"):
        cases = _cases()
        config = LabConfig.load()
        config = LabConfig(**{**config.__dict__, "device": args.device})
        case_ids = [args.case] if args.command == "run" else args.cases
        results = []
        for case_id in case_ids:
            case = find_case(cases, case_id)
            for trial in range(1, args.trials + 1):
                result = run_case(case, config, trial=trial,
                                  attach_running=getattr(args, 'attach_running', False),
                                  interaction_mode=getattr(args, 'interaction_mode', 'native'),
                                  positive_control=getattr(args, 'positive_control', False))
                results.append(result.to_dict())
                if result.execution_status.value not in {'PASS', 'UNSUPPORTED'}:
                    _json(results)
                    return 1
        _json(results)
        return 0 if all(result["execution_status"] in ("PASS", "UNSUPPORTED") for result in results) else 1
    if args.command == "export":
        destination = export_results(args.output)
        _json({"format": args.format, "path": str(destination)})
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
