import io
import json
import unittest
from unittest.mock import patch

from mobile_bui.config import LabConfig
from mobile_bui.runner import _collector_observation
from mobile_bui.driver_factory import chrome_capabilities


class CollectorObservationTests(unittest.TestCase):
    def collect(self, payload):
        response = io.BytesIO(json.dumps(payload).encode())
        with patch('mobile_bui.runner.urllib.request.urlopen', return_value=response):
            return _collector_observation(LabConfig(), 'run', 'case')

    def test_successful_empty_collector_response_is_available(self):
        self.assertEqual(dict(available=True, events=[]), self.collect([]))

    def test_actual_attributed_reports_are_preserved(self):
        events = [dict(id=1, run_id='run', case_id='case', event_type='report')]
        self.assertEqual(dict(available=True, events=events), self.collect(events))

    def test_invalid_or_wrong_run_response_is_unavailable(self):
        for payload in ({'error': 'server failure'}, [{}],
                        [dict(id=1, run_id='other', case_id='case', event_type='report')]):
            observation = self.collect(payload)
            self.assertFalse(observation['available'])
            self.assertIn('ValueError', observation['error'])

    def test_transport_failure_is_not_an_empty_success(self):
        with patch('mobile_bui.runner.urllib.request.urlopen', side_effect=TimeoutError('collector timeout')):
            observation = _collector_observation(LabConfig(), 'run', 'case')
        self.assertFalse(observation['available'])
        self.assertIn('collector timeout', observation['error'])

    def test_explicit_driver_disables_downloads_without_changing_default(self):
        caps = chrome_capabilities('emulator-5556', attach_running=True,
                                   chromedriver_executable='verified.exe', page_load_strategy='none')
        self.assertEqual('verified.exe', caps['appium:chromedriverExecutable'])
        self.assertFalse(caps['appium:chromedriverAutodownload'])
        self.assertEqual('none', caps['pageLoadStrategy'])
        self.assertTrue(chrome_capabilities()['appium:chromedriverAutodownload'])


if __name__ == '__main__':
    unittest.main()
