"""Parsers for the config/account formats this auditor understands.

All parsers are pure functions over text: no filesystem access, no
execution, and malformed lines are returned as data (so checks can
report them) instead of raising.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


# ---------------------------------------------------------------- sshd

@dataclass
class SshdConfig:
    """Global sshd directives.

    sshd uses the *first* obtained value for most keywords, so the
    parser keeps the first occurrence and records later duplicates.
    Directives inside a ``Match`` block are conditional and are not
    treated as global settings.
    """

    values: dict[str, str] = field(default_factory=dict)
    duplicates: list[tuple[str, str, str]] = field(default_factory=list)  # key, kept, ignored
    match_blocks: int = 0
    malformed: list[str] = field(default_factory=list)

    def get(self, key: str) -> str | None:
        return self.values.get(key.lower())


def parse_sshd_config(text: str) -> SshdConfig:
    config = SshdConfig()
    in_match = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Keyword and value may be separated by whitespace or '='.
        if "=" in line and line.split("=", 1)[0].strip().count(" ") == 0:
            key, _, value = line.partition("=")
        else:
            parts = line.split(None, 1)
            if len(parts) != 2:
                config.malformed.append(line)
                continue
            key, value = parts
        key = key.strip().lower()
        value = value.strip()
        if key == "match":
            in_match = True
            config.match_blocks += 1
            continue
        if in_match:
            continue
        if key in config.values:
            config.duplicates.append((key, config.values[key], value))
        else:
            config.values[key] = value
    return config


# -------------------------------------------------------------- passwd

@dataclass(frozen=True)
class PasswdEntry:
    name: str
    password_field: str
    uid: int | None
    gid: int | None
    gecos: str
    home: str
    shell: str
    raw: str


def _to_int(value: str) -> int | None:
    try:
        return int(value)
    except ValueError:
        return None


def parse_passwd(text: str) -> tuple[list[PasswdEntry], list[str]]:
    entries: list[PasswdEntry] = []
    malformed: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7:
            malformed.append(line)
            continue
        name, pw, uid, gid, gecos, home, shell = fields
        entries.append(
            PasswdEntry(name, pw, _to_int(uid), _to_int(gid), gecos, home, shell, line)
        )
    return entries, malformed


# -------------------------------------------------------------- shadow

@dataclass(frozen=True)
class ShadowEntry:
    name: str
    # The password field is classified, never stored verbatim, so a real
    # hash can never leak into a report through this object.
    password_state: str  # "empty" | "locked" | "placeholder" | "hash-present"
    last_change_days: int | None
    min_days: int | None
    max_days: int | None
    warn_days: int | None
    inactive_days: int | None
    expire_days: int | None


def classify_shadow_password(field_value: str) -> str:
    if field_value == "":
        return "empty"
    if field_value in ("x", "*", "!", "!!"):
        return "locked" if field_value.startswith("!") or field_value == "*" else "placeholder"
    if field_value.startswith("!") or field_value.startswith("*"):
        # Locked account that may still carry an old hash after the mark.
        return "locked"
    return "hash-present"


def parse_shadow(text: str) -> tuple[list[ShadowEntry], list[str]]:
    entries: list[ShadowEntry] = []
    malformed: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 2:
            malformed.append(fields[0] if fields else line)
            continue
        # Pad missing aging fields; extra fields are ignored.
        fields = (fields + [""] * 9)[:9]
        name, pw, lastchg, mind, maxd, warnd, inactive, expire, _reserved = fields
        entries.append(
            ShadowEntry(
                name=name,
                password_state=classify_shadow_password(pw),
                last_change_days=_to_int(lastchg),
                min_days=_to_int(mind),
                max_days=_to_int(maxd),
                warn_days=_to_int(warnd),
                inactive_days=_to_int(inactive),
                expire_days=_to_int(expire),
            )
        )
    return entries, malformed


# -------------------------------------------------------------- sysctl

def parse_sysctl_conf(text: str) -> dict[str, str]:
    """Parse sysctl.conf-style ``key = value`` lines.

    Unlike sshd, sysctl applies files in order and the *last* value
    wins, so later lines overwrite earlier ones here.
    """
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().lstrip("-")  # leading '-' means "ignore errors"
        values[key] = value.strip()
    return values


def parse_sysctl_json(text: str) -> dict[str, str]:
    """Parse a JSON object mapping sysctl keys to values."""
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("sysctl JSON must be an object mapping keys to values")
    return {str(k): str(v) for k, v in data.items()}


# --------------------------------------------------------- permissions

@dataclass(frozen=True)
class PermissionEntry:
    path: str
    mode: int | None  # permission bits, e.g. 0o640
    owner: str = ""
    group: str = ""


def parse_mode(value: object) -> int | None:
    """Accept '0640', '640', '0o640', or an integer like 416 (0o640)."""
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 8)
        except ValueError:
            return None
    return None


def parse_permissions_json(text: str) -> list[PermissionEntry]:
    """Parse file-permission metadata.

    Accepted shapes::

        {"files": [{"path": "/etc/shadow", "mode": "0640",
                    "owner": "root", "group": "shadow"}]}
        {"/etc/shadow": {"mode": "0640", "owner": "root"}}
        {"/etc/shadow": "0640"}
    """
    data = json.loads(text)
    entries: list[PermissionEntry] = []
    if isinstance(data, dict) and isinstance(data.get("files"), list):
        for item in data["files"]:
            if not isinstance(item, dict) or "path" not in item:
                continue
            entries.append(
                PermissionEntry(
                    path=str(item["path"]),
                    mode=parse_mode(item.get("mode")),
                    owner=str(item.get("owner", "")),
                    group=str(item.get("group", "")),
                )
            )
    elif isinstance(data, dict):
        for path, spec in data.items():
            if isinstance(spec, dict):
                entries.append(
                    PermissionEntry(
                        path=str(path),
                        mode=parse_mode(spec.get("mode")),
                        owner=str(spec.get("owner", "")),
                        group=str(spec.get("group", "")),
                    )
                )
            else:
                entries.append(PermissionEntry(path=str(path), mode=parse_mode(spec)))
    else:
        raise ValueError("permissions JSON must be an object")
    return entries
