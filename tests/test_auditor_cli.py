import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from linux_hardening.auditor import audit_root
from linux_hardening.cli import main
from linux_hardening.models import Severity

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE = REPO_ROOT / "examples" / "sample-root"
HARDENED = REPO_ROOT / "examples" / "hardened-root"


def write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class AuditorTests(unittest.TestCase):
    def test_sample_fixture_produces_findings(self):
        report = audit_root(SAMPLE)
        self.assertGreater(len(report.findings), 20)
        self.assertEqual(report.max_severity(), Severity.CRITICAL)
        categories = {f.category for f in report.findings}
        self.assertEqual(categories, {"ssh", "accounts", "sysctl", "permissions"})
        self.assertEqual(report.sources_missing, [])

    def test_hardened_fixture_is_clean(self):
        report = audit_root(HARDENED)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.heuristic_score(), 100)

    def test_sample_is_deterministic(self):
        first = audit_root(SAMPLE).to_dict()
        second = audit_root(SAMPLE).to_dict()
        self.assertEqual(first, second)

    def test_missing_files_are_findings_not_crashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = audit_root(tmp)
        self.assertTrue(report.sources_missing)
        self.assertTrue(all(f.check_id == "GEN001" for f in report.findings))

    def test_nonexistent_root(self):
        report = audit_root("/definitely/not/a/real/path")
        self.assertEqual([f.check_id for f in report.findings], ["GEN000"])

    def test_alternate_sshd_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "etc/sshd_config", "PermitRootLogin yes\n")
            report = audit_root(root, categories=("ssh",))
        self.assertIn("etc/sshd_config", report.sources_checked)
        self.assertTrue(any(f.check_id == "SSH010" for f in report.findings))

    def test_sysctl_d_merges_and_later_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "etc/sysctl.conf", "net.ipv4.ip_forward = 1\n")
            write(root, "etc/sysctl.d/99-hardening.conf", "net.ipv4.ip_forward = 0\n")
            report = audit_root(root, categories=("sysctl",))
        self.assertFalse(any("ip_forward" in f.title and "Unsafe" in f.title
                             for f in report.findings))

    def test_sysctl_json_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "sysctl.json", '{"net.ipv4.ip_forward": 1}')
            report = audit_root(root, categories=("sysctl",))
        self.assertTrue(any("ip_forward" in f.title and "Unsafe" in f.title
                            for f in report.findings))

    def test_invalid_permissions_json_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "permissions.json", "{not json")
            report = audit_root(root, categories=("permissions",))
        self.assertEqual([f.check_id for f in report.findings], ["GEN003"])

    def test_audit_does_not_modify_fixture(self):
        before = {p: p.read_bytes() for p in SAMPLE.rglob("*") if p.is_file()}
        audit_root(SAMPLE)
        after = {p: p.read_bytes() for p in SAMPLE.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_no_secret_leak_in_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/a:/bin/bash\n")
            write(root, "etc/shadow", "alice:SECRET_VALUE:0:0:99999:7:::\n")
            report = audit_root(root, categories=("accounts",))
        self.assertNotIn("SECRET_VALUE", json.dumps(report.to_dict()))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_json_output_and_exit_1_on_critical(self):
        code, out, _ = self.run_cli(["--root", str(SAMPLE)])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["tool"], "linux-hardening-auditor")
        self.assertTrue(data["read_only"])
        self.assertGreater(data["summary"]["by_severity"]["critical"], 0)

    def test_hardened_exit_0(self):
        code, out, _ = self.run_cli(["--root", str(HARDENED)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["total_findings"], 0)

    def test_markdown_output(self):
        code, out, _ = self.run_cli(
            ["--root", str(SAMPLE), "--format", "markdown", "--fail-on", "never"]
        )
        self.assertEqual(code, 0)
        self.assertIn("# Linux Hardening Audit Report", out)
        self.assertIn("Remediation", out)

    def test_min_severity_filters_display(self):
        _code, out, _ = self.run_cli(
            ["--root", str(SAMPLE), "--min-severity", "critical", "--fail-on", "never"]
        )
        data = json.loads(out)
        self.assertTrue(all(f["severity"] == "critical" for f in data["findings"]))

    def test_fail_on_threshold(self):
        code, _out, _err = self.run_cli(
            ["--root", str(SAMPLE), "--checks", "sysctl", "--fail-on", "critical"]
        )
        self.assertEqual(code, 0)  # sysctl fixture has no critical findings
        code, _out, _err = self.run_cli(
            ["--root", str(SAMPLE), "--checks", "sysctl", "--fail-on", "high"]
        )
        self.assertEqual(code, 1)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.md"
            code, out, _err = self.run_cli(
                ["--root", str(HARDENED), "--format", "markdown",
                 "--output", str(target)]
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertIn("No findings", target.read_text(encoding="utf-8"))

    def test_unknown_category_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli(["--root", str(SAMPLE), "--checks", "nonsense"])
        self.assertEqual(ctx.exception.code, 2)

    def test_bad_severity_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli(["--root", str(SAMPLE), "--min-severity", "spicy"])
        self.assertEqual(ctx.exception.code, 2)

    def test_help_exits_zero(self):
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli(["--help"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
