import unittest
from mobile_bui.config import PROJECT_ROOT
from mobile_bui.geometry import chrome_toolbar_translation


class GeometryTests(unittest.TestCase):
    def setUp(self):
        self.xml = (PROJECT_ROOT / 'results/trials/6dede84f-2663-4185-916c-10b8d778566f_1680_DEPTH1_trial1/baseline_native.xml').read_text()
        self.geometry = dict(x=8, y=8, width=35, height=18, ratio=2.625,
                             inner_width=412, inner_height=786, top_level=True, scale=1)

    def test_real_placeholder_fixture_matches_visible_link(self):
        point = chrome_toolbar_translation(self.xml, self.geometry)
        self.assertEqual((67, 320), (point.x, point.y))

    def test_uncertain_viewport_is_rejected(self):
        for extra in ({'inner_height': 800}, {'inner_width': 500}, {'scale': 1.5}, {'top_level': False}, {'y': -50}):
            with self.subTest(extra=extra), self.assertRaises(RuntimeError):
                chrome_toolbar_translation(self.xml, {**self.geometry, **extra})
