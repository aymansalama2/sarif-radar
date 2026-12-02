import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from sarif_radar import markdown, summarize


class SarifRadarTests(unittest.TestCase):
    def test_summarizes_fixture(self):
        report = json.loads((Path(__file__).parent / "report.sarif").read_text())
        summary = summarize(report)
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["by_severity"]["high"], 1)
        self.assertIn("SARIF Radar", markdown(summary))

    def test_empty_report_is_valid(self):
        self.assertEqual(summarize({"runs": []})["total"], 0)


if __name__ == "__main__":
    unittest.main()
