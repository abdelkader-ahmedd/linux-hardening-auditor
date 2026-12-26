# Check catalog

Every finding carries a stable check ID. IDs are grouped by category;
severities reflect a typical internet-facing server and are judgment
calls, not benchmark mappings.

## General (`GEN`)

| ID | Meaning |
| --- | --- |
| GEN000 | Audit root missing / not a directory |
| GEN001 | Expected input file missing (checks could not run) |
| GEN002 | `sysctl.json` unparseable |
| GEN003 | `permissions.json` unparseable |

## SSH (`SSH`) — `etc/ssh/sshd_config`

| ID | Check |
| --- | --- |
| SSH000 | Malformed line |
| SSH001 | Duplicate directive (first value wins in sshd) |
| SSH010/011 | `PermitRootLogin yes` / not set explicitly |
| SSH020/021 | `PasswordAuthentication yes` / not set (default yes) |
| SSH030 | `PermitEmptyPasswords yes` (critical) |
| SSH031 | `PubkeyAuthentication no` |
| SSH032 | Keyboard-interactive auth enabled |
| SSH040–042 | `MaxAuthTries` missing / non-numeric / > 4 |
| SSH050 | `X11Forwarding yes` |
| SSH051 | `AllowTcpForwarding yes` |
| SSH052 | `HostbasedAuthentication yes` |
| SSH053 | `IgnoreRhosts no` |
| SSH060 | SSH protocol 1 enabled (critical) |
| SSH070 | `UsePAM no` |
| SSH080 | `LoginGraceTime` > 120s |
| SSH081 | No `ClientAliveInterval` idle timeout |
| SSH082 | `MaxSessions` > 10 |
| SSH090 | No `AllowUsers`/`AllowGroups` (info) |

## Accounts (`ACC`) — `etc/passwd`, `etc/shadow`

| ID | Check |
| --- | --- |
| ACC000 | Malformed passwd line |
| ACC010 | Extra UID 0 account (critical) |
| ACC011 | No UID 0 account |
| ACC020 | Empty password field in passwd (critical) |
| ACC021 | Hash stored in world-readable passwd (redacted) |
| ACC022 | Non-numeric UID |
| ACC030/031 | Duplicate username / shared UID |
| ACC040 | System account (UID < 1000) with interactive shell |
| ACC041 | Regular account with nologin shell (info) |
| ACC042 | Relative home directory |
| ACC100 | Malformed shadow line |
| ACC110 | Empty password in shadow (critical) |
| ACC120 | Password change forced at next login (info) |
| ACC121/122 | Password never expires / max age > 365 days |
| ACC123/124 | No minimum age / short expiry warning (info) |
| ACC130 | Shadow entry without a passwd account |

## Sysctl (`SYS001`–`SYS020`)

One ID per key in `checks_sysctl.RULES` (assigned in sorted key
order): protected hardlinks/symlinks, `suid_dumpable`,
`dmesg_restrict`, `kptr_restrict`, `randomize_va_space`,
`unprivileged_bpf_disabled`, `ptrace_scope`, `log_martians`,
`accept_redirects` (v4/v6, all/default), `accept_source_route`,
`send_redirects`, `rp_filter` (all/default),
`icmp_echo_ignore_broadcasts`, `ip_forward`, `tcp_syncookies`,
IPv6 forwarding. A key absent from the input is reported at `info`
severity ("not set explicitly"), because the runtime default is
unknown to a fixture audit.

## Permissions (`PERM`) — `permissions.json` or live stat

| ID | Check |
| --- | --- |
| PERM000 | Mode unparseable (file not actually checked) |
| PERM010 | Sensitive file mode exceeds its maximum (shadow 0640, sudoers 0440, sshd_config 0600, passwd/group 0644, …) |
| PERM011 | Sensitive file not owned by root |
| PERM020 | Private key readable/writable by group or others (critical) |
| PERM021 | `authorized_keys` writable by group/others |
| PERM022 | World-writable file |
| PERM030/031 | Setuid / setgid bit present (info: confirm intentional) |
