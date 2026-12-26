"""Checks over sensitive-file permission metadata (or live stat data)."""

from __future__ import annotations

import stat

from .models import Finding, Severity
from .parsers import PermissionEntry

CATEGORY = "permissions"

# path -> (maximum acceptable mode, severity when exceeded, why)
# A mode "exceeds" the maximum if it grants any bit the maximum does not.
SENSITIVE_FILES: dict[str, tuple[int, Severity, str]] = {
    "/etc/shadow": (0o640, Severity.CRITICAL, "shadow holds password hashes; world access enables offline cracking."),
    "/etc/gshadow": (0o640, Severity.HIGH, "gshadow holds group password hashes."),
    "/etc/passwd": (0o644, Severity.HIGH, "passwd must not be writable by non-root users (account injection)."),
    "/etc/group": (0o644, Severity.MEDIUM, "group must not be writable by non-root users (privilege-group injection)."),
    "/etc/sudoers": (0o440, Severity.CRITICAL, "sudoers controls root access; writable sudoers means trivial privilege escalation."),
    "/etc/ssh/sshd_config": (0o600, Severity.HIGH, "sshd_config controls remote access policy."),
    "/etc/sshd_config": (0o600, Severity.HIGH, "sshd_config controls remote access policy."),
    "/boot/grub/grub.cfg": (0o600, Severity.MEDIUM, "Bootloader config can contain passwords and kernel arguments."),
    "/etc/crontab": (0o600, Severity.HIGH, "crontab entries run as root on a schedule."),
}

WORLD_WRITABLE = 0o002
GROUP_WRITABLE = 0o020
WORLD_READABLE = 0o004


def format_mode(mode: int) -> str:
    return f"{stat.filemode(stat.S_IFREG | mode)} ({mode:04o})"


def _is_private_key(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return (
        name.startswith("ssh_host_") and name.endswith("_key")
    ) or name in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa") or path.endswith(".key")


def _is_authorized_keys(path: str) -> bool:
    return path.rsplit("/", 1)[-1] == "authorized_keys"


def check_permissions(entries: list[PermissionEntry], source: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(check_id, title, severity, description, remediation, evidence):
        findings.append(Finding(check_id, title, severity, CATEGORY,
                                description, remediation, evidence, source))

    for entry in entries:
        if entry.mode is None:
            add(
                "PERM000", f"Unparseable permission mode for {entry.path}", Severity.LOW,
                "The metadata mode could not be parsed as octal, so this file "
                "was not actually checked.",
                "Record the mode as an octal string such as \"0640\".",
                evidence=entry.path,
            )
            continue
        mode = entry.mode & 0o7777
        evidence = f"{entry.path}: {format_mode(mode)} owner={entry.owner or '?'} group={entry.group or '?'}"

        rule = SENSITIVE_FILES.get(entry.path)
        if rule is not None:
            max_mode, severity, why = rule
            extra = mode & ~max_mode
            if extra:
                add(
                    "PERM010", f"Permissions too open: {entry.path}", severity,
                    why,
                    f"Run 'chmod {max_mode:04o} {entry.path}' and confirm owner/group.",
                    evidence=f"{evidence}; expected at most {max_mode:04o}",
                )
            if entry.owner and entry.owner != "root":
                add(
                    "PERM011", f"Sensitive file not owned by root: {entry.path}", Severity.HIGH,
                    "A non-root owner can change permissions and content of a "
                    "security-critical file.",
                    f"Run 'chown root {entry.path}' after verifying the file's contents.",
                    evidence=evidence,
                )
            continue

        if _is_private_key(entry.path) and mode & (WORLD_READABLE | WORLD_WRITABLE | GROUP_WRITABLE | 0o040):
            add(
                "PERM020", f"Private key readable by others: {entry.path}", Severity.CRITICAL,
                "Anyone who can read a private key can impersonate its owner/host.",
                f"Run 'chmod 600 {entry.path}' and rotate the key if it was exposed.",
                evidence=evidence,
            )
        elif _is_authorized_keys(entry.path) and mode & (WORLD_WRITABLE | GROUP_WRITABLE):
            add(
                "PERM021", f"authorized_keys writable by others: {entry.path}", Severity.HIGH,
                "Writable authorized_keys lets others add their own SSH key.",
                f"Run 'chmod 600 {entry.path}'.",
                evidence=evidence,
            )
        elif mode & WORLD_WRITABLE:
            add(
                "PERM022", f"World-writable file: {entry.path}", Severity.MEDIUM,
                "World-writable files can be modified by any local user.",
                f"Remove world-write: 'chmod o-w {entry.path}'.",
                evidence=evidence,
            )
        if mode & 0o4000:  # setuid
            add(
                "PERM030", f"Setuid bit set: {entry.path}", Severity.INFO,
                "Setuid binaries run with the owner's privileges; each one "
                "should be known and intentional.",
                "Confirm this binary is expected; remove the bit with 'chmod u-s' if not.",
                evidence=evidence,
            )
        if mode & 0o2000:  # setgid
            add(
                "PERM031", f"Setgid bit set: {entry.path}", Severity.INFO,
                "Setgid binaries run with the group's privileges; each one "
                "should be known and intentional.",
                "Confirm this binary is expected; remove the bit with 'chmod g-s' if not.",
                evidence=evidence,
            )

    return findings
