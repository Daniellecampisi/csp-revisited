from __future__ import annotations

from typing import Any

from .models import ExecutionStatus, OracleStatus


def classify_observations(
    source_set: str,
    *,
    action_supported: bool,
    navigation_success: bool,
    resulting_scheme: str | None,
    script_executed: bool | None,
    report_received: bool,
    csp_violations: list[dict[str, Any]] | None = None,
    baseline_report_received: bool = False,
    observation_complete: bool = True,
) -> tuple[OracleStatus, ExecutionStatus, str]:
    if not action_supported:
        return OracleStatus.UNSUPPORTED, ExecutionStatus.UNSUPPORTED, "No validated Android equivalent for the source interaction."
    if baseline_report_received:
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "Report request preceded the interaction; attribution is ambiguous."
    if not navigation_success:
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "Interaction did not produce a verifiable new document."
    expected_scheme = {"blob": "blob", "data": "data"}.get(source_set)
    if expected_scheme is None:
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "No case-specific oracle is defined."
    if resulting_scheme != expected_scheme and not report_received:
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, f"Expected {expected_scheme} result, observed {resulting_scheme or 'unknown'} scheme."
    if report_received:
        return (
            OracleStatus.CANDIDATE_INCONSISTENCY,
            ExecutionStatus.FAIL,
            "The tracked report endpoint was reached after the BUI action; manual CSP/specification review is required.",
        )
    if not observation_complete:
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "Post-interaction observation or CSP violation telemetry is incomplete."
    if script_executed is None:
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "Script-execution sentinel could not be read."
    if source_set == "data" and script_executed:
        return (
            OracleStatus.CANDIDATE_INCONSISTENCY,
            ExecutionStatus.FAIL,
            "The nonce-free data script executed under the selected script-src policy; manual CSP/specification review is required.",
        )
    if source_set == "blob" and not script_executed:
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "Blob payload did not set its execution sentinel."
    required_directive = "connect-src" if source_set == "blob" else "script-src"
    violation = any(required_directive in str(item.get("message", "")).lower() for item in (csp_violations or []))
    if not violation:
        return (
            OracleStatus.INCONCLUSIVE,
            ExecutionStatus.INCONCLUSIVE,
            f"No {required_directive} violation evidence was observed; absence of a report alone does not prove CSP enforcement.",
        )
    if source_set == "blob":
        return OracleStatus.CONSISTENT, ExecutionStatus.PASS, "Blob script executed and connect-src violation evidence supports blocking of the tracked request."
    return OracleStatus.CONSISTENT, ExecutionStatus.PASS, "Data script did not execute and script-src violation evidence supports CSP enforcement."
