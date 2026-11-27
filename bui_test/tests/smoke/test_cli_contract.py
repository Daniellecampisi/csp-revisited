import unittest

from mobile_bui.cli import build_parser


class CliContractTests(unittest.TestCase):
    def test_documented_commands_parse(self):
        parser = build_parser()
        for arguments in (
            ["inventory"], ["import-corpus"], ["validate-corpus"], ["serve"],
            ["list-scenarios"], ["smoke-new-tab"], ["run", "--case", "2479_DEPTH1"],
            ["run-pilot"], ["export", "--format", "csv"],
        ):
            self.assertEqual(arguments[0], parser.parse_args(arguments).command)

    def test_default_pilot_excludes_unsupported_blob_case(self):
        self.assertEqual(["1680_DEPTH1"], build_parser().parse_args(["run-pilot"]).cases)


if __name__ == "__main__":
    unittest.main()
