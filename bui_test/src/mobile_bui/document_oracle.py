"""Case-aware observation oracle. Unknown execution is never nonexecution."""
from __future__ import annotations

import re
from urllib.parse import unquote
from .models import ExecutionStatus, OracleStatus

ORACLE_VERSION = 'android-document-v1.2'
REPORT = 'http://10.0.2.2:8765/report/report'


def evaluate(case, *, href, document, logs, reports, baseline_reports,
             telemetry_complete, positive_control=False):
    url = document.get('url', '')
    same_url = unquote(url) == unquote(href) if case.source_set == 'data' else url == href
    navigated = same_url and url.startswith(case.source_set + ':')
    loaded = navigated and document.get('ready') in {'interactive', 'complete'}
    attributed = []
    for entry in logs:
        message = str(entry.get('message', ''))
        source = re.match(r'^(.*?)\s+\d+(?::\d+)?\s', message)
        exact = bool(source and unquote(source.group(1)) == unquote(url))
        if navigated and exact:
            attributed.append(entry)
    directive = 'connect-src' if case.source_set == 'blob' else 'script-src'
    blocks = [entry for entry in attributed
              if directive in entry['message']
              and ('blocked' in entry['message'].lower()
                   or (case.source_set == 'data' and
                       'refused to execute inline script because it violates' in entry['message'].lower())
                   or (case.source_set == 'blob' and re.search(
                       r"refused to connect to '.+' because it violates the following content security policy directive:",
                       entry['message'], re.IGNORECASE)))
              and ('violat' in entry['message'].lower() or 'refused' in entry['message'].lower())
              and (REPORT in entry['message'] if case.source_set == 'blob'
                   else 'inline script' in entry['message'].lower())]
    executed = document.get('script_executed')
    if case.source_set == 'blob' and blocks:
        executed = True  # Single fetch in exact known payload; blob-source diagnostic.
    observations = dict(oracle_version=ORACLE_VERSION, expected_directive=directive,
                        exact_destination=navigated, document_loaded=loaded,
                        script_execution_established=executed,
                        fetch_attempt_observed=True if case.source_set == 'blob' and blocks else None,
                        collector_received=bool(reports), attributed_browser_logs=attributed,
                        csp_block_evidence=blocks,
                        structured_violation_event='not instrumented',
                        execution_marker_available=case.template_id in {'sep_100', 'sep_134'})
    status, execution = OracleStatus.INCONCLUSIVE, ExecutionStatus.INCONCLUSIVE
    reason = 'Navigation or observation is incomplete; no CSP verdict.'
    if baseline_reports:
        reason = 'Report preceded interaction; attribution is ambiguous.'
    elif not telemetry_complete:
        reason = 'Browser or collector telemetry is incomplete.'
    elif positive_control:
        if reports and document.get('ready') in {'interactive', 'complete'}:
            status, execution = OracleStatus.CONSISTENT, ExecutionStatus.PASS
            reason = 'Permissive-policy positive control reached the tracked collector.'
        else:
            reason = 'Positive control did not establish collector liveness.'
    elif loaded:
        if reports or (case.source_set == 'data' and executed is True):
            status, execution = OracleStatus.CANDIDATE_INCONSISTENCY, ExecutionStatus.FAIL
            reason = 'Unexpected execution/report; candidate requires source and policy review.'
        elif blocks:
            status, execution = OracleStatus.CONSISTENT, ExecutionStatus.PASS
            reason = ('Blob script/fetch and blob-attributed connect-src blocking observed.'
                      if case.source_set == 'blob' else
                      'Expected data document loaded; data-attributed inline script-src block observed. '
                      'Missing execution marker in uninstrumented templates remains unknown.')
        else:
            reason = f'No correctly attributed {directive} block; report absence alone is insufficient.'
    return status, execution, reason, observations
