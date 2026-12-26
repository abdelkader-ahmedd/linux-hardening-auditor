"""Orchestrates a read-only audit of one root directory.

Expected layout under the root (every file optional; a missing file
becomes a finding, not a crash)::

    etc/ssh/sshd_config   (or etc/sshd_config)
    etc/passwd
    etc/shadow            (fixtures: use ! / * / x placeholders, no real hashes)
    etc/sysctl.conf, etc/sysctl.d/*.conf, and/or sysctl.json
    permissions.json      (file-permission metadata; see parsers)

When auditing the live system (root == "/"), permission metadata is
usually absent, so the sensitive paths are stat'ed directly instead.
Nothing here writes to the audited tree.
"""

from __future__ import annotations

import os
import pwd
import grp
from pathlib import Path

from .checks_accounts import check_passwd, check_shadow
from .checks_permissions import SENSITIVE_FILES, check_permissions
from .checks_sshd import check_sshd
from .checks_sysctl import check_sysctl
from .models import Finding, Report, Severity
from .parsers import (
    PermissionEntry,
    parse_passwd,
    parse_permissions_json,
    parse_shadow,
    parse_sshd_config,
    parse_sysctl_conf,
    parse_sysctl_json,
)

ALL_CATEGORIES = ("ssh", "accounts", "sysctl", "permissions")


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _missing(report: Report, label: str, category: str, severity: Severity, hint: str) -> None:
    report.sources_missing.append(label)
    report.findings.append(Finding(
        check_id="GEN001",
        title=f"Missing input: {label}",
        severity=severity,
        category=category,
        description=f"{label} was not found under the audited root, so its "
                    "checks could not run. Absence is reported, not assumed safe.",
        remediation=hint,
        evidence=f"{label}: not present",
        source=label,
    ))


def audit_root(
    root: str | Path,
    categories: tuple[str, ...] = ALL_CATEGORIES,
    permissions_file: str | Path | None = None,
    stat_system_files: bool = False,
) -> Report:
    root_path = Path(root)
    report = Report(root=str(root_path))

    if not root_path.is_dir():
        report.findings.append(Finding(
            "GEN000", "Audit root does not exist or is not a directory",
            Severity.HIGH, "general",
            "No checks could run because the root path is not a directory.",
            "Pass an existing directory with --root, or --system for '/'.",
            evidence=str(root_path), source=str(root_path),
        ))
        return report

    if "ssh" in categories:
        _audit_sshd(root_path, report)
    if "accounts" in categories:
        _audit_accounts(root_path, report)
    if "sysctl" in categories:
        _audit_sysctl(root_path, report)
    if "permissions" in categories:
        _audit_permissions(root_path, report, permissions_file, stat_system_files)
    return report


def _audit_sshd(root: Path, report: Report) -> None:
    for relative in ("etc/ssh/sshd_config", "etc/sshd_config"):
        text = _read(root / relative)
        if text is not None:
            report.sources_checked.append(relative)
            report.findings.extend(check_sshd(parse_sshd_config(text), relative))
            return
    _missing(report, "etc/ssh/sshd_config", "ssh", Severity.MEDIUM,
             "If SSH is not installed this may be fine; otherwise provide the config.")


def _audit_accounts(root: Path, report: Report) -> None:
    passwd_names: set[str] | None = None
    passwd_text = _read(root / "etc/passwd")
    if passwd_text is None:
        _missing(report, "etc/passwd", "accounts", Severity.MEDIUM,
                 "Provide etc/passwd in the fixture, or audit a real root.")
    else:
        report.sources_checked.append("etc/passwd")
        entries, malformed = parse_passwd(passwd_text)
        passwd_names = {e.name for e in entries}
        report.findings.extend(check_passwd(entries, malformed, "etc/passwd"))

    shadow_text = _read(root / "etc/shadow")
    if shadow_text is None:
        _missing(report, "etc/shadow", "accounts", Severity.LOW,
                 "Provide etc/shadow (placeholders only in fixtures) to enable aging checks. "
                 "On a live system it is root-readable only.")
    else:
        report.sources_checked.append("etc/shadow")
        entries, malformed = parse_shadow(shadow_text)
        report.findings.extend(check_shadow(entries, malformed, passwd_names, "etc/shadow"))


def _audit_sysctl(root: Path, report: Report) -> None:
    values: dict[str, str] = {}
    found_any = False

    json_text = _read(root / "sysctl.json")
    if json_text is not None:
        try:
            values.update(parse_sysctl_json(json_text))
            report.sources_checked.append("sysctl.json")
            found_any = True
        except ValueError as exc:
            report.findings.append(Finding(
                "GEN002", "Unparseable sysctl.json", Severity.MEDIUM, "sysctl",
                "The sysctl JSON fixture could not be parsed, so its values were ignored.",
                "Fix the JSON: an object mapping sysctl keys to values.",
                evidence=str(exc), source="sysctl.json",
            ))

    conf_paths = [root / "etc/sysctl.conf"]
    sysctl_d = root / "etc/sysctl.d"
    if sysctl_d.is_dir():
        conf_paths.extend(sorted(sysctl_d.glob("*.conf")))
    for path in conf_paths:
        text = _read(path)
        if text is None:
            continue
        relative = str(path.relative_to(root))
        report.sources_checked.append(relative)
        # Later files win, matching sysctl --system ordering closely enough
        # for a fixture audit.
        values.update(parse_sysctl_conf(text))
        found_any = True

    if not found_any:
        _missing(report, "etc/sysctl.conf (or sysctl.json)", "sysctl", Severity.LOW,
                 "Provide etc/sysctl.conf, etc/sysctl.d/*.conf, or sysctl.json.")
        return
    report.findings.extend(check_sysctl(values, "sysctl"))


def _audit_permissions(
    root: Path,
    report: Report,
    permissions_file: str | Path | None,
    stat_system_files: bool,
) -> None:
    candidates: list[Path] = []
    if permissions_file is not None:
        candidates.append(Path(permissions_file))
    candidates.extend([root / "permissions.json", root / "etc/permissions.json"])

    for path in candidates:
        text = _read(path)
        if text is None:
            continue
        label = str(path) if permissions_file is not None and path == Path(permissions_file) else str(path.relative_to(root))
        try:
            entries = parse_permissions_json(text)
        except ValueError as exc:
            report.findings.append(Finding(
                "GEN003", "Unparseable permissions metadata", Severity.MEDIUM, "permissions",
                "The permissions JSON could not be parsed, so no permission checks ran.",
                "Fix the JSON shape documented in the README.",
                evidence=str(exc), source=label,
            ))
            return
        report.sources_checked.append(label)
        report.findings.extend(check_permissions(entries, label))
        return

    if stat_system_files:
        entries = _stat_sensitive_files(root)
        if entries:
            report.sources_checked.append("live stat of sensitive paths")
            report.findings.extend(check_permissions(entries, "stat"))
            return

    _missing(report, "permissions.json", "permissions", Severity.LOW,
             "Provide permissions.json metadata, or use --system to stat live paths.")


def _stat_sensitive_files(root: Path) -> list[PermissionEntry]:
    entries: list[PermissionEntry] = []
    for absolute in SENSITIVE_FILES:
        path = root / absolute.lstrip("/")
        try:
            info = os.stat(path)
        except OSError:
            continue
        entries.append(PermissionEntry(
            path=absolute,
            mode=info.st_mode & 0o7777,
            owner=_owner_name(info.st_uid),
            group=_group_name(info.st_gid),
        ))
    return entries


def _owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, OverflowError):
        return str(gid)
