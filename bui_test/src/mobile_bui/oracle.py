from __future__ import annotations

from .models import ExecutionStatus, OracleStatus


def classify_observations(
    source_set: str,
    *,
    action_supported: bool,
    navigation_success: bool,
    resulting_scheme: str | None,
    script_executed: bool | None,
    report_received: bool,
) -> tuple[OracleStatus, ExecutionStatus, str]:
    if not action_supported:
        return OracleStatus.UNSUPPORTED, ExecutionStatus.UNSUPPORTED, "No validated Android equivalent for the source interaction."
    if not navigation_success:
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "Interaction did not produce a verifiable new document."
    if report_received:
        return (
            OracleStatus.CANDIDATE_INCONSISTENCY,
            ExecutionStatus.FAIL,
            "The adapted report endpoint was reached after the BUI action; manual CSP/specification review is required.",
        )
    if source_set == "blob":
        if resulting_scheme != "blob":
            return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, f"Expected blob result, observed {resulting_scheme or 'unknown'} scheme."
        if script_executed is True:
            return (
                OracleStatus.CONSISTENT,
                ExecutionStatus.PASS,
                "Nonce script executed, while its connect-src-disallowed report request did not reach the collector.",
            )
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "Blob opened but script-execution telemetry was absent."
    if source_set == "data":
        if resulting_scheme == "data":
            return (
                OracleStatus.CONSISTENT,
                ExecutionStatus.PASS,
                "Data document remained loaded and the script-triggered report navigation did not occur.",
            )
        return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, f"No report arrived, but final scheme was {resulting_scheme or 'unknown'}."
    return OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE, "No case-specific oracle is defined."
