from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


def _json_ready(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {key: _json_ready(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_ready(item) for item in value]
    return value


class ActionSupport(str, Enum):
    IMPLEMENTED = "IMPLEMENTED"
    CANDIDATE_EQUIVALENT_NEEDS_VALIDATION = "CANDIDATE_EQUIVALENT_NEEDS_VALIDATION"
    UNSUPPORTED = "UNSUPPORTED"
    INVALID_SOURCE = "INVALID_SOURCE"


class OracleStatus(str, Enum):
    CONSISTENT = "CONSISTENT"
    CANDIDATE_INCONSISTENCY = "CANDIDATE_INCONSISTENCY"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"


class ExecutionStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


@dataclass(frozen=True)
class ScenarioAction:
    action_type: str
    selector: str
    title: str
    interaction_num: str | list[str] | int | None
    support: ActionSupport
    android_mapping: str | None
    equivalence_note: str


@dataclass(frozen=True)
class ScenarioCase:
    case_id: str
    source_set: str
    source_browser: str
    source_path: str
    original_corpus_url: str
    template_id: str
    csp: str
    actions: list[ScenarioAction]
    raw_sha256: str

    @property
    def primary_action(self) -> ScenarioAction:
        return self.actions[0]

    def to_dict(self) -> dict[str, Any]:
        return _json_ready(asdict(self))


@dataclass
class TrialResult:
    run_id: str
    timestamp_utc: str
    trial: int
    case_id: str
    source_set: str
    upstream_commit: str
    original_html_filename: str
    original_html_sha256: str
    original_json_filename: str
    original_json_sha256: str
    source_browser: str
    tested_browser: str
    original_corpus_url: str
    adapted_url: str
    csp: str
    response_csp_header: str | None
    interaction_source_title: str
    interaction_source_type: str
    android_mapping: str | None
    precondition_satisfied: bool
    navigation_success: bool
    new_tab_count: int
    resulting_url: str | None
    resulting_scheme: str | None
    script_executed: bool | None
    report_request_received: bool
    csp_violations: list[dict[str, Any]] = field(default_factory=list)
    baseline_observations: dict[str, Any] = field(default_factory=dict)
    post_observations: dict[str, Any] = field(default_factory=dict)
    environment: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, str] = field(default_factory=dict)
    oracle_status: OracleStatus = OracleStatus.INCONCLUSIVE
    execution_status: ExecutionStatus = ExecutionStatus.INCONCLUSIVE
    reason: str = ""
    adaptation_notes: list[str] = field(default_factory=list)
    fidelity_flags: list[str] = field(default_factory=list)
    result_origin: str = "synthetic_fixture"
    adapted_html_sha256: str | None = None
    interaction_mode: str = "native"
    record_type: str = "EXPERIMENT"
    availability_status: str = "NOT_YET_TESTED"
    failure_stage: str | None = None
    interaction_outcome: str = "NOT_ATTEMPTED"
    navigation_outcome: str = "NOT_ATTEMPTED"
    csp_observations: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _json_ready(asdict(self))
