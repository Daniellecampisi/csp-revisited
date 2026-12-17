from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from firefox_data_native import data_oracle, menu_choice


class FirefoxDataEvidenceTests(unittest.TestCase):
    def args(self):
        href = 'data:text/html,<script>tracked()</script>'
        return dict(href=href, post=dict(url=href, ready='complete', script_executed=False),
                    contexts=dict(contexts=[dict(context='target', url=href)]),
                    events=[dict(method='log.entryAdded', params=dict(source=dict(context='target'),
                        text='Content-Security-Policy: blocked inline script (script-src) because it violates policy'))],
                    reports=[], baseline_reports=[], marker_available=True, telemetry_complete=True)

    def test_attributed_block_is_consistent(self):
        self.assertEqual(data_oracle(**self.args())[:2], ('CONSISTENT', 'PASS'))

    def test_missing_marker_stays_unknown(self):
        args = self.args(); args['marker_available'] = False
        self.assertIsNone(data_oracle(**args)[2]['script_execution_established'])

    def test_report_absence_without_browser_block_is_inconclusive(self):
        args = self.args(); args['events'] = []
        self.assertEqual(data_oracle(**args)[0], 'INCONCLUSIVE')

    def test_wrong_context_or_destination_cannot_establish_block(self):
        for change in ('context', 'destination', 'baseline', 'telemetry'):
            args = self.args()
            if change == 'context': args['events'][0]['params']['source']['context'] = 'creator'
            if change == 'destination': args['post']['url'] = 'about:blank'
            if change == 'baseline': args['baseline_reports'] = [{'id': 1}]
            if change == 'telemetry': args['telemetry_complete'] = False
            self.assertEqual(data_oracle(**args)[0], 'INCONCLUSIVE', change)

    def test_unexpected_execution_requires_review(self):
        args = self.args(); args['post']['script_executed'] = True
        self.assertEqual(data_oracle(**args)[0], 'CANDIDATE_INCONSISTENCY')

    def test_unrecognized_screen_does_not_prove_unavailability(self):
        with self.assertRaises(RuntimeError):
            menu_choice('<hierarchy><node text="Copy link"/></hierarchy>', 'data:test', {'Open in new tab'})

    def test_identified_menu_without_action_is_unavailable(self):
        xml = '<hierarchy><node resource-id="org.mozilla.firefox:id/parentPanel"/><node resource-id="org.mozilla.firefox:id/titleView" text="data:test"/><node text="Copy link"/></hierarchy>'
        self.assertIsNone(menu_choice(xml, 'data:test', {'Open in new tab'}))

    def test_actual_compressed_firefox_menu_is_identified(self):
        root = Path(__file__).resolve().parents[2]
        bundle = root / 'results/firefox/data_native_689bef08-0c5d-4d63-b6fc-34ef7e1f750d'
        # Recorded evidence is optional outside this research workspace.
        if not bundle.exists(): self.skipTest('Local live-device evidence absent')
        import json
        href = json.loads((bundle / 'target_link.json').read_text())['href']
        self.assertIsNone(menu_choice((bundle / 'context_menu_native.xml').read_text(), href, {'Open in new tab'}))


if __name__ == '__main__':
    unittest.main()
