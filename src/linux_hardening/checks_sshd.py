"""Checks over a parsed sshd_config.

Defaults cited below are OpenSSH defaults; a missing directive is
reported with the default it implies, not assumed to be hardened.
"""

from __future__ import annotations

from .models import Finding, Severity
from .parsers import SshdConfig

CATEGORY = "ssh"


def _f(check_id, title, severity, description, remediation, evidence="", source=""):
    return Finding(check_id, title, severity, CATEGORY, description, remediation, evidence, source)


def _yes_no(config: SshdConfig, key: str) -> str | None:
    value = config.get(key)
    return value.strip().lower() if value is not None else None


def check_sshd(config: SshdConfig, source: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(*args, **kwargs):
        findings.append(_f(*args, source=source, **kwargs))

    for line in config.malformed:
        add(
            "SSH000", "Malformed sshd_config line", Severity.LOW,
            "A line could not be parsed as 'Keyword value'; sshd may reject the file.",
            "Fix or remove the line, then validate with 'sshd -t'.",
            evidence=line,
        )

    for key, kept, ignored in config.duplicates:
        add(
            "SSH001", f"Duplicate sshd directive: {key}", Severity.LOW,
            "sshd uses the first obtained value for most keywords, so the later "
            "value is silently ignored and can mislead reviewers.",
            "Remove the duplicate so only the intended value remains.",
            evidence=f"{key}: first value {kept!r} wins, later {ignored!r} ignored",
        )

    root_login = _yes_no(config, "permitrootlogin")
    if root_login == "yes":
        add(
            "SSH010", "SSH root login with password allowed", Severity.HIGH,
            "PermitRootLogin yes lets attackers brute-force the most valuable "
            "account directly over SSH.",
            "Set 'PermitRootLogin no' (or 'prohibit-password' if key-based root "
            "access is genuinely required) and use sudo from a named account.",
            evidence="PermitRootLogin yes",
        )
    elif root_login is None:
        add(
            "SSH011", "PermitRootLogin not set explicitly", Severity.LOW,
            "The OpenSSH default is 'prohibit-password'; relying on the default "
            "makes intent unclear and version-dependent.",
            "Set 'PermitRootLogin no' explicitly.",
        )

    password_auth = _yes_no(config, "passwordauthentication")
    if password_auth == "yes":
        add(
            "SSH020", "SSH password authentication enabled", Severity.MEDIUM,
            "Password logins are exposed to credential guessing and stuffing.",
            "Prefer key-based auth: set 'PasswordAuthentication no' after "
            "confirming key access works for every needed account.",
            evidence="PasswordAuthentication yes",
        )
    elif password_auth is None:
        add(
            "SSH021", "PasswordAuthentication not set explicitly", Severity.LOW,
            "The OpenSSH default is 'yes', so password logins are likely enabled.",
            "Set 'PasswordAuthentication no' if key-based auth is in place.",
        )

    if _yes_no(config, "permitemptypasswords") == "yes":
        add(
            "SSH030", "SSH empty passwords permitted", Severity.CRITICAL,
            "PermitEmptyPasswords yes allows login to accounts with empty "
            "passwords without any credential.",
            "Set 'PermitEmptyPasswords no' and lock or set passwords on empty accounts.",
            evidence="PermitEmptyPasswords yes",
        )

    if _yes_no(config, "pubkeyauthentication") == "no":
        add(
            "SSH031", "SSH public-key authentication disabled", Severity.MEDIUM,
            "Disabling key auth pushes users toward reusable passwords.",
            "Set 'PubkeyAuthentication yes'.",
            evidence="PubkeyAuthentication no",
        )

    kbd = _yes_no(config, "kbdinteractiveauthentication")
    challenge = _yes_no(config, "challengeresponseauthentication")
    if kbd == "yes" or challenge == "yes":
        add(
            "SSH032", "SSH keyboard-interactive authentication enabled", Severity.LOW,
            "Keyboard-interactive auth can re-enable password prompts even when "
            "PasswordAuthentication is off, depending on PAM configuration.",
            "Set 'KbdInteractiveAuthentication no' unless it is required for MFA.",
            evidence=f"KbdInteractiveAuthentication={kbd}, ChallengeResponseAuthentication={challenge}",
        )

    max_auth = config.get("maxauthtries")
    if max_auth is None:
        add(
            "SSH040", "MaxAuthTries not set", Severity.LOW,
            "The OpenSSH default allows 6 authentication attempts per connection.",
            "Set 'MaxAuthTries 3' (or another small value) to slow guessing.",
        )
    else:
        try:
            tries = int(max_auth)
        except ValueError:
            tries = -1
        if tries < 0:
            add(
                "SSH041", "MaxAuthTries is not a number", Severity.LOW,
                "A non-numeric MaxAuthTries can make sshd refuse to start.",
                "Set 'MaxAuthTries' to a small integer such as 3.",
                evidence=f"MaxAuthTries {max_auth}",
            )
        elif tries > 4:
            add(
                "SSH042", "MaxAuthTries is high", Severity.MEDIUM,
                f"{tries} attempts per connection gives guessing attacks more "
                "tries before reconnecting.",
                "Set 'MaxAuthTries 3'.",
                evidence=f"MaxAuthTries {tries}",
            )

    if _yes_no(config, "x11forwarding") == "yes":
        add(
            "SSH050", "SSH X11 forwarding enabled", Severity.LOW,
            "X11 forwarding exposes the client's display to the server side and "
            "is rarely needed on hardened servers.",
            "Set 'X11Forwarding no' unless a documented workflow needs it.",
            evidence="X11Forwarding yes",
        )

    if _yes_no(config, "allowtcpforwarding") in ("yes", "all"):
        add(
            "SSH051", "SSH TCP forwarding enabled", Severity.LOW,
            "TCP forwarding lets SSH users pivot to other internal services.",
            "Set 'AllowTcpForwarding no' unless tunneling is an intended feature.",
            evidence=f"AllowTcpForwarding {config.get('allowtcpforwarding')}",
        )

    if _yes_no(config, "hostbasedauthentication") == "yes":
        add(
            "SSH052", "SSH host-based authentication enabled", Severity.MEDIUM,
            "Host-based auth trusts other machines instead of user credentials.",
            "Set 'HostbasedAuthentication no'.",
            evidence="HostbasedAuthentication yes",
        )

    if _yes_no(config, "ignorerhosts") == "no":
        add(
            "SSH053", "SSH rhosts files are honored", Severity.MEDIUM,
            "IgnoreRhosts no re-enables legacy .rhosts trust relationships.",
            "Set 'IgnoreRhosts yes'.",
            evidence="IgnoreRhosts no",
        )

    protocol = config.get("protocol")
    if protocol is not None and "1" in protocol.replace(",", " ").split():
        add(
            "SSH060", "SSH protocol 1 enabled", Severity.CRITICAL,
            "SSH protocol 1 has known cryptographic weaknesses and is obsolete.",
            "Remove the Protocol directive (modern OpenSSH is protocol 2 only).",
            evidence=f"Protocol {protocol}",
        )

    if _yes_no(config, "usepam") == "no":
        add(
            "SSH070", "SSH PAM integration disabled", Severity.MEDIUM,
            "UsePAM no bypasses PAM account/session controls such as lockout "
            "and access restrictions.",
            "Set 'UsePAM yes' on Linux systems that use PAM.",
            evidence="UsePAM no",
        )

    grace = config.get("logingracetime")
    if grace is not None:
        seconds = _parse_duration_seconds(grace)
        if seconds is not None and seconds > 120:
            add(
                "SSH080", "SSH LoginGraceTime is long", Severity.LOW,
                "A long grace time holds unauthenticated connections open longer.",
                "Set 'LoginGraceTime 60'.",
                evidence=f"LoginGraceTime {grace}",
            )

    alive = config.get("clientaliveinterval")
    if alive is None or alive.strip() == "0":
        add(
            "SSH081", "SSH idle sessions are not timed out", Severity.LOW,
            "Without ClientAliveInterval, idle SSH sessions can stay open "
            "indefinitely.",
            "Set 'ClientAliveInterval 300' and 'ClientAliveCountMax 2'.",
            evidence=f"ClientAliveInterval {alive}" if alive else "directive missing",
        )

    max_sessions = config.get("maxsessions")
    if max_sessions is not None:
        try:
            if int(max_sessions) > 10:
                add(
                    "SSH082", "SSH MaxSessions is high", Severity.LOW,
                    "Many multiplexed sessions per connection widen abuse of a "
                    "single authenticated connection.",
                    "Set 'MaxSessions' to a small value such as 4.",
                    evidence=f"MaxSessions {max_sessions}",
                )
        except ValueError:
            pass

    if config.get("allowusers") is None and config.get("allowgroups") is None:
        add(
            "SSH090", "No SSH AllowUsers/AllowGroups restriction", Severity.INFO,
            "Any local account can attempt SSH login; an allow-list reduces "
            "the exposed account set.",
            "Consider 'AllowGroups ssh-users' with only intended members.",
        )

    return findings


def _parse_duration_seconds(value: str) -> int | None:
    """Parse sshd durations like '120', '2m', '1h' into seconds."""
    text = value.strip().lower()
    multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    if text and text[-1] in multipliers:
        number, factor = text[:-1], multipliers[text[-1]]
    else:
        number, factor = text, 1
    try:
        return int(number) * factor
    except ValueError:
        return None
