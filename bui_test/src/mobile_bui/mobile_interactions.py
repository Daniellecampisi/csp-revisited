"""Dedicated native-mobile fixture routes; original corpus routes stay unchanged."""
from hashlib import sha256
from html import escape
from uuid import uuid4
from flask import make_response, request
from .config import PROJECT_ROOT

PAGE = '/mobile-experiments/page'
EVENTS = '/mobile-experiments/events'
BLOCKED = '/mobile-experiments/blocked'
POLICY = ("script-src 'nonce-123'; connect-src http://10.0.2.2:8765/mobile-experiments/events "
          "http://10.0.2.2:8765/mobile-experiments/page; report-uri /mobile-experiments/report")
FIXTURE = PROJECT_ROOT / 'fixtures/mobile_interactions.html'


def baseline_blocks(violations, url, report):
    """Select enforced connect-src violations for this document and target only."""
    return [v for v in violations if v.get('documentURI') == url
            and v.get('blockedURI') == report
            and v.get('effectiveDirective') == 'connect-src'
            and v.get('disposition') == 'enforce']

def register_mobile_interactions(app, record_event):
    @app.route(PAGE, methods=['GET','HEAD'])
    def mobile_interaction_page():
        doc = str(uuid4()) if request.method == 'GET' else ''
        title = 'MOBILE ' + request.args.get('case_id','page') + ' ' + request.args.get('run_id','')[:8]
        body = FIXTURE.read_text(encoding='utf-8').replace('__TITLE__',escape(title)).replace('__DOCUMENT_ID__',doc)
        response = make_response(body if request.method == 'GET' else '')
        response.headers.update({'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':POLICY,
                                 'Cache-Control':'no-store','X-Mobile-Document-ID':doc})
        return response

    @app.after_request
    def mobile_response_log(response):
        if request.path == PAGE:
            record_event('mobile_response', details={'document_id':response.headers.get('X-Mobile-Document-ID'),
                'response_headers':dict(response.headers),'status':response.status_code,
                'fixture_sha256':sha256(FIXTURE.read_bytes()).hexdigest()})
        return response

    @app.post(EVENTS)
    def mobile_event():
        record_event('mobile_event')
        return '',204

    @app.post('/mobile-experiments/report')
    def mobile_csp_report():
        record_event('mobile_csp_report')
        return '',204

    @app.route(BLOCKED, methods=['GET','POST'])
    def mobile_blocked_request():
        record_event('mobile_blocked')
        return 'BLOCKED_REQUEST_REACHED_SERVER',200
