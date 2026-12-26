"""Checks over passwd/shadow fixture data.

Shadow password fields are classified by the parser and never copied
into findings, so reports cannot leak password hashes.
"""

from __future__ import annotations

from collections import Counter

from .models import Finding, Severity
from .parsers import PasswdEntry, ShadowEntry

CATEGORY = "accounts"
INTERACTIVE_SHELLS = {"/bin/bash", "/bin/sh", "/bin/zsh", "/bin/fish", "/bin/dash", "/usr/bin/bash", "/usr/bin/zsh"}
NON_LOGIN_SHELLS = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync"}


def _f(check_id, title, severity, description, remediation, evidence="", source=""):
    return Finding(check_id, title, severity, CATEGORY, description, remediation, evidence, source)


def check_passwd(entries: list[PasswdEntry], malformed: list[str], source: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(*args, **kwargs):
        findings.append(_f(*args, source=source, **kwargs))

    for line in malformed:
        add(
            "ACC000", "Malformed passwd line", Severity.LOW,
            "A passwd line does not have the expected 7 colon-separated fields.",
            "Fix or remove the line; validate with 'pwck'.",
            evidence=line.split(":")[0] + ":<redacted>" if ":" in line else "<line>",
        )

    uid_zero = [e for e in entries if e.uid == 0]
    for entry in uid_zero:
        if entry.name != "root":
            add(
                "ACC010", f"Extra UID 0 account: {entry.name}", Severity.CRITICAL,
                "Any account with UID 0 has full root privileges, whatever its name.",
                "Remove the account or change its UID; investigate how it was created.",
                evidence=f"{entry.name}: uid=0 shell={entry.shell}",
            )
    if entries and not uid_zero:
        add(
            "ACC011", "No UID 0 (root) account found", Severity.MEDIUM,
            "A passwd file without a UID 0 account usually means a broken or "
            "incomplete account database.",
            "Verify the account database; restore root if this is a real system.",
        )

    for entry in entries:
        if entry.password_field == "":
            add(
                "ACC020", f"Empty password field in passwd: {entry.name}", Severity.CRITICAL,
                "An empty password field can allow passwordless login depending "
                "on PAM/SSH settings.",
                "Lock the account ('usermod -L') or set a strong password; "
                "ensure the field is 'x' with the hash in shadow.",
                evidence=f"{entry.name}: password field is empty",
            )
        elif entry.password_field not in ("x", "*"):
            add(
                "ACC021", f"Password hash stored in passwd: {entry.name}", Severity.HIGH,
                "passwd is world-readable, so a hash stored there is exposed to "
                "every local user for offline cracking. (Value not shown.)",
                "Move hashes to shadow ('pwconv') so passwd contains only 'x'.",
                evidence=f"{entry.name}: password field is not 'x' (value redacted)",
            )
        if entry.uid is None:
            add(
                "ACC022", f"Non-numeric UID for {entry.name}", Severity.MEDIUM,
                "A non-numeric UID breaks account lookups and access checks.",
                "Fix the UID to a number; validate with 'pwck'.",
                evidence=f"{entry.name}: uid field is not numeric",
            )

    for name, count in Counter(e.name for e in entries).items():
        if count > 1:
            add(
                "ACC030", f"Duplicate username: {name}", Severity.MEDIUM,
                "Duplicate usernames make authentication and auditing ambiguous.",
                "Remove or rename the duplicate entries.",
                evidence=f"{name} appears {count} times",
            )
    # UID 0 duplicates are already critical above; report other shared UIDs.
    for uid, count in Counter(e.uid for e in entries if e.uid not in (None, 0)).items():
        if count > 1:
            names = ", ".join(e.name for e in entries if e.uid == uid)
            add(
                "ACC031", f"Shared UID {uid}", Severity.MEDIUM,
                "Accounts sharing a UID share file ownership and cannot be "
                "told apart in audit logs.",
                "Give each account its own UID.",
                evidence=f"uid {uid}: {names}",
            )

    for entry in entries:
        if (
            entry.uid is not None
            and 0 < entry.uid < 1000
            and entry.shell in INTERACTIVE_SHELLS
        ):
            add(
                "ACC040", f"System account with interactive shell: {entry.name}", Severity.LOW,
                "Service/system accounts (UID < 1000) normally cannot log in; an "
                "interactive shell widens the login surface.",
                "Set the shell to /usr/sbin/nologin unless interactive use is required.",
                evidence=f"{entry.name}: uid={entry.uid} shell={entry.shell}",
            )
        if entry.uid is not None and entry.uid >= 1000 and entry.shell in NON_LOGIN_SHELLS:
            add(
                "ACC041", f"Regular account cannot log in: {entry.name}", Severity.INFO,
                "A UID >= 1000 account with a nologin/false shell may be an "
                "intentionally disabled user or a leftover account.",
                "Confirm the account is still needed; remove stale accounts.",
                evidence=f"{entry.name}: uid={entry.uid} shell={entry.shell}",
            )
        if entry.home and not entry.home.startswith("/"):
            add(
                "ACC042", f"Relative home directory for {entry.name}", Severity.LOW,
                "Home directories should be absolute paths.",
                "Set an absolute home path such as /home/<user>.",
                evidence=f"{entry.name}: home={entry.home}",
            )

    return findings


def check_shadow(
    entries: list[ShadowEntry],
    malformed: list[str],
    passwd_names: set[str] | None,
    source: str,
) -> list[Finding]:
    findings: list[Finding] = []

    def add(*args, **kwargs):
        findings.append(_f(*args, source=source, **kwargs))

    for name in malformed:
        add(
            "ACC100", "Malformed shadow line", Severity.LOW,
            "A shadow line could not be parsed.",
            "Fix or remove the line; validate with 'pwck'.",
            evidence=f"account field: {name}",
        )

    for entry in entries:
        if entry.password_state == "empty":
            add(
                "ACC110", f"Empty password in shadow: {entry.name}", Severity.CRITICAL,
                "An empty shadow password field means no password is required "
                "for this account (subject to PAM/SSH policy).",
                "Lock the account or set a strong password immediately.",
                evidence=f"{entry.name}: password field empty",
            )
        if entry.last_change_days == 0 and entry.password_state == "hash-present":
            add(
                "ACC120", f"Password must be changed at next login: {entry.name}", Severity.INFO,
                "last-change = 0 forces a password change at next login, which "
                "is expected right after provisioning.",
                "No action if intentional; confirm the user completed the change.",
                evidence=f"{entry.name}: last_change=0",
            )
        if entry.max_days is not None and entry.password_state == "hash-present":
            if entry.max_days >= 99999:
                add(
                    "ACC121", f"Password never expires: {entry.name}", Severity.LOW,
                    "A max age of 99999 days effectively disables password aging.",
                    "Set a finite max age (for example 90-365 days) if your "
                    "policy requires rotation, or document the exception.",
                    evidence=f"{entry.name}: max_days={entry.max_days}",
                )
            elif entry.max_days > 365:
                add(
                    "ACC122", f"Long password max age: {entry.name}", Severity.LOW,
                    "Passwords valid for over a year stay useful to an attacker "
                    "for a long time if leaked.",
                    "Consider a max age of 365 days or less, per local policy.",
                    evidence=f"{entry.name}: max_days={entry.max_days}",
                )
        if (
            entry.min_days == 0
            and entry.password_state == "hash-present"
            and entry.max_days not in (None, 0)
        ):
            add(
                "ACC123", f"No minimum password age: {entry.name}", Severity.INFO,
                "min_days = 0 lets a user cycle straight back to a previous "
                "password when rotation is enforced.",
                "Set a small minimum age (for example 1 day) if rotation is used.",
                evidence=f"{entry.name}: min_days=0",
            )
        if (
            entry.warn_days is not None
            and entry.warn_days < 7
            and entry.password_state == "hash-present"
            and entry.max_days not in (None, 0, 99999)
        ):
            add(
                "ACC124", f"Short password-expiry warning: {entry.name}", Severity.INFO,
                "Users get less than a week of warning before password expiry.",
                "Set warn_days to 7 or more.",
                evidence=f"{entry.name}: warn_days={entry.warn_days}",
            )
        if passwd_names is not None and entry.name not in passwd_names:
            add(
                "ACC130", f"Shadow entry without passwd account: {entry.name}", Severity.LOW,
                "An orphan shadow entry suggests a partially removed account.",
                "Remove the orphan entry or restore the account; validate with 'pwck'.",
                evidence=entry.name,
            )

    return findings
