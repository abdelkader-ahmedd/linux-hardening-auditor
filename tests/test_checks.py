import unittest

from linux_hardening.checks_accounts import check_passwd, check_shadow
from linux_hardening.checks_permissions import check_permissions, format_mode
from linux_hardening.checks_sshd import check_sshd
from linux_hardening.checks_sysctl import RULES, check_sysctl
from linux_hardening.models import Severity
from linux_hardening.parsers import (
    PermissionEntry,
    parse_passwd,
    parse_shadow,
    parse_sshd_config,
)


def ids(findings):
    return [f.check_id for f in findings]


class SshdCheckTests(unittest.TestCase):
    def test_root_login_yes_is_high(self):
        findings = check_sshd(parse_sshd_config("PermitRootLogin yes\n"), "cfg")
        match = [f for f in findings if f.check_id == "SSH010"]
        self.assertEqual(match[0].severity, Severity.HIGH)

    def test_prohibit_password_is_accepted(self):
        findings = check_sshd(parse_sshd_config("PermitRootLogin prohibit-password\n"), "cfg")
        self.assertNotIn("SSH010", ids(findings))
        self.assertNotIn("SSH011", ids(findings))

    def test_empty_config_reports_defaults(self):
        findings = check_sshd(parse_sshd_config(""), "cfg")
        self.assertIn("SSH011", ids(findings))  # PermitRootLogin unset
        self.assertIn("SSH021", ids(findings))  # PasswordAuthentication unset
        self.assertIn("SSH040", ids(findings))  # MaxAuthTries unset

    def test_max_auth_tries_threshold(self):
        ok = check_sshd(parse_sshd_config("MaxAuthTries 4\n"), "cfg")
        bad = check_sshd(parse_sshd_config("MaxAuthTries 5\n"), "cfg")
        junk = check_sshd(parse_sshd_config("MaxAuthTries many\n"), "cfg")
        self.assertNotIn("SSH042", ids(ok))
        self.assertIn("SSH042", ids(bad))
        self.assertIn("SSH041", ids(junk))

    def test_login_grace_time_units(self):
        findings = check_sshd(parse_sshd_config("LoginGraceTime 2m\n"), "cfg")
        self.assertNotIn("SSH080", ids(findings))  # 120s is the boundary
        findings = check_sshd(parse_sshd_config("LoginGraceTime 3m\n"), "cfg")
        self.assertIn("SSH080", ids(findings))

    def test_protocol_1_critical(self):
        findings = check_sshd(parse_sshd_config("Protocol 2,1\n"), "cfg")
        match = [f for f in findings if f.check_id == "SSH060"]
        self.assertEqual(match[0].severity, Severity.CRITICAL)


class AccountCheckTests(unittest.TestCase):
    def test_extra_uid_zero_critical(self):
        entries, malformed = parse_passwd(
            "root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash\n"
        )
        findings = check_passwd(entries, malformed, "etc/passwd")
        match = [f for f in findings if f.check_id == "ACC010"]
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0].severity, Severity.CRITICAL)

    def test_hash_in_passwd_redacted(self):
        entries, malformed = parse_passwd(
            "root:x:0:0::/root:/bin/bash\nlegacy:SECRET_VALUE:1000:1000::/home/l:/bin/bash\n"
        )
        findings = check_passwd(entries, malformed, "etc/passwd")
        self.assertIn("ACC021", ids(findings))
        self.assertNotIn("SECRET_VALUE", " ".join(f.evidence for f in findings))

    def test_duplicate_name_and_shared_uid(self):
        entries, malformed = parse_passwd(
            "root:x:0:0::/root:/bin/bash\n"
            "bob:x:1000:1000::/home/bob:/bin/bash\n"
            "bob:x:1001:1001::/home/bob2:/bin/bash\n"
            "carol:x:1000:1000::/home/carol:/bin/bash\n"
        )
        findings = check_passwd(entries, malformed, "etc/passwd")
        self.assertIn("ACC030", ids(findings))
        self.assertIn("ACC031", ids(findings))

    def test_shadow_empty_password_and_aging(self):
        entries, malformed = parse_shadow(
            "alice::19500:0:99999:7:::\n"
            "bob:PLACEHOLDER:19500:0:99999:7:::\n"
            "locked:!:19500:0:99999:7:::\n"
        )
        findings = check_shadow(entries, malformed, {"alice", "bob", "locked"}, "etc/shadow")
        self.assertIn("ACC110", ids(findings))
        # Aging is only flagged for accounts with a usable password.
        never_expires = [f for f in findings if f.check_id == "ACC121"]
        self.assertEqual(len(never_expires), 1)
        self.assertIn("bob", never_expires[0].title)

    def test_shadow_orphan(self):
        entries, malformed = parse_shadow("ghost:!:19500:1:180:14:::\n")
        findings = check_shadow(entries, malformed, {"root"}, "etc/shadow")
        self.assertIn("ACC130", ids(findings))


class SysctlCheckTests(unittest.TestCase):
    def test_all_safe_values_no_findings(self):
        values = {key: sorted(expected)[0] for key, (expected, _s, _w) in RULES.items()}
        self.assertEqual(check_sysctl(values, "sysctl"), [])

    def test_missing_keys_are_info_not_unsafe(self):
        findings = check_sysctl({}, "sysctl")
        self.assertEqual(len(findings), len(RULES))
        self.assertTrue(all(f.severity is Severity.INFO for f in findings))

    def test_unsafe_value_severity(self):
        findings = check_sysctl({"kernel.randomize_va_space": "0"}, "sysctl")
        match = [f for f in findings if "randomize_va_space" in f.title]
        self.assertEqual(match[0].severity, Severity.HIGH)

    def test_rp_filter_loose_mode_accepted(self):
        findings = check_sysctl({"net.ipv4.conf.all.rp_filter": "2"}, "sysctl")
        self.assertFalse(any("rp_filter" in f.title and "Unsafe" in f.title for f in findings))


class PermissionCheckTests(unittest.TestCase):
    def test_shadow_world_readable_critical(self):
        findings = check_permissions(
            [PermissionEntry("/etc/shadow", 0o644, "root", "shadow")], "permissions.json"
        )
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_shadow_0640_ok(self):
        findings = check_permissions(
            [PermissionEntry("/etc/shadow", 0o640, "root", "shadow")], "permissions.json"
        )
        self.assertEqual(findings, [])

    def test_sudoers_owner_write_is_extra(self):
        # 0640 grants owner-write, which the 0440 maximum does not allow.
        findings = check_permissions(
            [PermissionEntry("/etc/sudoers", 0o640, "root", "root")], "permissions.json"
        )
        self.assertIn("PERM010", ids(findings))

    def test_private_key_group_readable(self):
        findings = check_permissions(
            [PermissionEntry("/home/a/.ssh/id_ed25519", 0o640, "a", "a")], "p"
        )
        self.assertIn("PERM020", ids(findings))

    def test_non_root_owner_of_sensitive_file(self):
        findings = check_permissions(
            [PermissionEntry("/etc/passwd", 0o644, "alice", "root")], "p"
        )
        self.assertIn("PERM011", ids(findings))

    def test_unparseable_mode_reported(self):
        findings = check_permissions([PermissionEntry("/etc/shadow", None)], "p")
        self.assertEqual(ids(findings), ["PERM000"])

    def test_format_mode(self):
        self.assertEqual(format_mode(0o640), "-rw-r----- (0640)")


if __name__ == "__main__":
    unittest.main()
