import unittest

from linux_hardening.parsers import (
    classify_shadow_password,
    parse_mode,
    parse_passwd,
    parse_permissions_json,
    parse_shadow,
    parse_sshd_config,
    parse_sysctl_conf,
    parse_sysctl_json,
)


class SshdParserTests(unittest.TestCase):
    def test_first_value_wins_and_duplicate_recorded(self):
        config = parse_sshd_config("PermitRootLogin yes\nPermitRootLogin no\n")
        self.assertEqual(config.get("permitrootlogin"), "yes")
        self.assertEqual(config.duplicates, [("permitrootlogin", "yes", "no")])

    def test_equals_separator_and_comments(self):
        config = parse_sshd_config("# comment\n\nMaxAuthTries=3\nX11Forwarding = no\n")
        self.assertEqual(config.get("maxauthtries"), "3")
        self.assertEqual(config.get("x11forwarding"), "no")

    def test_match_block_directives_are_not_global(self):
        config = parse_sshd_config(
            "PasswordAuthentication yes\nMatch User bob\n    PasswordAuthentication no\n"
        )
        self.assertEqual(config.get("passwordauthentication"), "yes")
        self.assertEqual(config.match_blocks, 1)
        self.assertEqual(config.duplicates, [])

    def test_malformed_line_recorded_not_raised(self):
        config = parse_sshd_config("JustOneWord\nPort 22\n")
        self.assertEqual(config.malformed, ["JustOneWord"])
        self.assertEqual(config.get("port"), "22")

    def test_case_insensitive_keys(self):
        config = parse_sshd_config("permitrootlogin NO\n")
        self.assertEqual(config.get("PermitRootLogin"), "NO")


class PasswdShadowParserTests(unittest.TestCase):
    def test_passwd_entries_and_malformed(self):
        entries, malformed = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\nbroken-line\n"
        )
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].uid, 0)
        self.assertEqual(malformed, ["broken-line"])

    def test_passwd_non_numeric_uid(self):
        entries, _ = parse_passwd("odd:x:abc:1000::/home/odd:/bin/bash\n")
        self.assertIsNone(entries[0].uid)

    def test_shadow_classification(self):
        self.assertEqual(classify_shadow_password(""), "empty")
        self.assertEqual(classify_shadow_password("!"), "locked")
        self.assertEqual(classify_shadow_password("*"), "locked")
        self.assertEqual(classify_shadow_password("x"), "placeholder")
        self.assertEqual(classify_shadow_password("!SOME_OLD_VALUE"), "locked")
        self.assertEqual(classify_shadow_password("PLACEHOLDER"), "hash-present")

    def test_shadow_never_stores_password_value(self):
        entries, _ = parse_shadow("alice:SECRET_VALUE:19500:1:180:14:::\n")
        self.assertEqual(entries[0].password_state, "hash-present")
        self.assertNotIn("SECRET_VALUE", repr(entries[0]))

    def test_shadow_short_line_padded(self):
        entries, malformed = parse_shadow("alice:!\n")
        self.assertEqual(malformed, [])
        self.assertIsNone(entries[0].max_days)


class SysctlParserTests(unittest.TestCase):
    def test_last_value_wins(self):
        values = parse_sysctl_conf("net.ipv4.ip_forward = 1\nnet.ipv4.ip_forward = 0\n")
        self.assertEqual(values["net.ipv4.ip_forward"], "0")

    def test_comments_and_dash_prefix(self):
        values = parse_sysctl_conf("# c\n; c\n-kernel.kptr_restrict = 2\n")
        self.assertEqual(values, {"kernel.kptr_restrict": "2"})

    def test_sysctl_json(self):
        self.assertEqual(parse_sysctl_json('{"a.b": 1}'), {"a.b": "1"})
        with self.assertRaises(ValueError):
            parse_sysctl_json('["not", "an", "object"]')


class PermissionsParserTests(unittest.TestCase):
    def test_files_list_shape(self):
        entries = parse_permissions_json(
            '{"files": [{"path": "/etc/shadow", "mode": "0640", "owner": "root"}]}'
        )
        self.assertEqual(entries[0].mode, 0o640)
        self.assertEqual(entries[0].owner, "root")

    def test_mapping_shapes(self):
        entries = parse_permissions_json(
            '{"/etc/passwd": {"mode": "0644"}, "/etc/group": "0644"}'
        )
        self.assertEqual([e.mode for e in entries], [0o644, 0o644])

    def test_parse_mode_variants(self):
        self.assertEqual(parse_mode("640"), 0o640)
        self.assertEqual(parse_mode(0o640), 0o640)
        self.assertIsNone(parse_mode("not-octal"))
        self.assertIsNone(parse_mode(None))


if __name__ == "__main__":
    unittest.main()
