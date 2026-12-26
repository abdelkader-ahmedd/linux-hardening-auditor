import json
import unittest

from linux_hardening.models import Finding, Report, Severity
from linux_hardening.report import render_json, render_markdown


def finding(check_id, severity):
    return Finding(check_id, f"title {check_id}", severity, "ssh",
                   "why", "fix it", evidence="ev", source="cfg")


class ReportTests(unittest.TestCase):
    def test_sorted_most_severe_first(self):
        report = Report(root="x", findings=[
            finding("B", Severity.LOW),
            finding("A", Severity.CRITICAL),
            finding("C", Severity.MEDIUM),
        ])
        self.assertEqual([f.check_id for f in report.sorted_findings()], ["A", "C", "B"])

    def test_counts_and_score_floor(self):
        report = Report(root="x", findings=[finding(str(i), Severity.CRITICAL)
                                            for i in range(10)])
        self.assertEqual(report.counts()["critical"], 10)
        self.assertEqual(report.heuristic_score(), 0)

    def test_json_shape(self):
        data = json.loads(render_json(Report(root="x", findings=[finding("A", Severity.HIGH)])))
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["summary"]["total_findings"], 1)
        self.assertIn("not a compliance", data["summary"]["heuristic_score_note"])

    def test_markdown_empty_report(self):
        text = render_markdown(Report(root="x"))
        self.assertIn("No findings", text)
        self.assertIn("not a guarantee", text)

    def test_severity_parse(self):
        self.assertIs(Severity.parse(" High "), Severity.HIGH)
        with self.assertRaises(ValueError):
            Severity.parse("spicy")


if __name__ == "__main__":
    unittest.main()
