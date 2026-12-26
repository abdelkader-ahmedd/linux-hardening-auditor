"""Checks over sysctl values from a fixture or config files.

Only values present in the input are judged as set; a missing key is
reported once per key as "not set explicitly" because the running
kernel default may differ from the fixture.
"""

from __future__ import annotations

from .models import Finding, Severity

CATEGORY = "sysctl"

# key -> (expected values, severity when wrong, why it matters, remediation hint)
RULES: dict[str, tuple[set[str], Severity, str]] = {
    "net.ipv4.ip_forward": (
        {"0"}, Severity.MEDIUM,
        "IP forwarding turns the host into a router and can bypass network segmentation.",
    ),
    "net.ipv6.conf.all.forwarding": (
        {"0"}, Severity.MEDIUM,
        "IPv6 forwarding turns the host into a router and can bypass network segmentation.",
    ),
    "net.ipv4.conf.all.rp_filter": (
        {"1", "2"}, Severity.MEDIUM,
        "Reverse-path filtering drops packets with spoofed source addresses.",
    ),
    "net.ipv4.conf.default.rp_filter": (
        {"1", "2"}, Severity.LOW,
        "New interfaces should inherit reverse-path filtering.",
    ),
    "net.ipv4.conf.all.accept_redirects": (
        {"0"}, Severity.MEDIUM,
        "ICMP redirects can reroute traffic through an attacker.",
    ),
    "net.ipv4.conf.default.accept_redirects": (
        {"0"}, Severity.LOW,
        "New interfaces should not accept ICMP redirects.",
    ),
    "net.ipv6.conf.all.accept_redirects": (
        {"0"}, Severity.MEDIUM,
        "ICMPv6 redirects can reroute traffic through an attacker.",
    ),
    "net.ipv4.conf.all.accept_source_route": (
        {"0"}, Severity.MEDIUM,
        "Source-routed packets let the sender dictate the path and bypass filters.",
    ),
    "net.ipv4.conf.all.send_redirects": (
        {"0"}, Severity.LOW,
        "A non-router host should not send ICMP redirects.",
    ),
    "net.ipv4.tcp_syncookies": (
        {"1"}, Severity.MEDIUM,
        "SYN cookies keep the host responsive during SYN-flood attempts.",
    ),
    "net.ipv4.icmp_echo_ignore_broadcasts": (
        {"1"}, Severity.LOW,
        "Ignoring broadcast ICMP echo reduces smurf-style amplification abuse.",
    ),
    "net.ipv4.conf.all.log_martians": (
        {"1"}, Severity.LOW,
        "Logging martian packets helps detect spoofing and misrouting.",
    ),
    "kernel.randomize_va_space": (
        {"2"}, Severity.HIGH,
        "Full ASLR (2) makes memory-corruption exploits less reliable.",
    ),
    "kernel.dmesg_restrict": (
        {"1"}, Severity.LOW,
        "Restricting dmesg hides kernel addresses and driver details from unprivileged users.",
    ),
    "kernel.kptr_restrict": (
        {"1", "2"}, Severity.LOW,
        "Restricting kernel pointers makes exploit development harder.",
    ),
    "kernel.yama.ptrace_scope": (
        {"1", "2", "3"}, Severity.LOW,
        "Restricting ptrace limits credential theft from other processes.",
    ),
    "fs.suid_dumpable": (
        {"0"}, Severity.MEDIUM,
        "Core dumps from setuid programs can leak privileged memory contents.",
    ),
    "fs.protected_hardlinks": (
        {"1"}, Severity.LOW,
        "Protected hardlinks prevent abusing hardlinks to files you do not own.",
    ),
    "fs.protected_symlinks": (
        {"1"}, Severity.LOW,
        "Protected symlinks reduce symlink attacks in world-writable directories.",
    ),
    "kernel.unprivileged_bpf_disabled": (
        {"1", "2"}, Severity.MEDIUM,
        "Unprivileged eBPF has been a recurring source of local privilege escalation.",
    ),
}


def check_sysctl(values: dict[str, str], source: str) -> list[Finding]:
    findings: list[Finding] = []
    for index, (key, (expected, severity, why)) in enumerate(sorted(RULES.items()), start=1):
        check_id = f"SYS{index:03d}"
        actual = values.get(key)
        expected_text = " or ".join(sorted(expected))
        if actual is None:
            findings.append(Finding(
                check_id, f"sysctl not set explicitly: {key}", Severity.INFO, CATEGORY,
                f"{why} The value is absent from the audited input, so the "
                "running default is unknown to this tool.",
                f"Set '{key} = {sorted(expected)[0]}' in /etc/sysctl.d/ if it fits this host's role.",
                evidence="key missing from input", source=source,
            ))
        elif actual.strip() not in expected:
            findings.append(Finding(
                check_id, f"Unsafe sysctl value: {key}", severity, CATEGORY,
                why,
                f"Set '{key} = {sorted(expected)[0]}' (expected {expected_text}) "
                "and apply with 'sysctl --system' after checking host role "
                "(routers/NAT hosts may legitimately differ).",
                evidence=f"{key} = {actual}", source=source,
            ))
    return findings
