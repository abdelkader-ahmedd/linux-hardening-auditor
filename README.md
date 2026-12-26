# Linux Hardening Auditor

A read-only command-line auditor for common Linux hardening mistakes:
SSH server settings, local accounts, kernel `sysctl` values, and
sensitive-file permissions. It audits a **fixture root directory** (a
folder that mirrors `/etc/...`), so it can be tested and demonstrated
deterministically without touching a real machine — or, with
`--system`, it inspects the live system's paths.

Built by [Abdelkader Ahmed](https://github.com/abdelkader-ahmedd) as a
hands-on cybersecurity lab project. It is a learning/portfolio tool,
not a compliance scanner: it does not claim CIS, STIG, or any other
benchmark coverage, and a clean report is not a guarantee that a
system is secure.

## Problem

Hardening checklists are easy to read and easy to get wrong in
practice: a duplicate `PermitRootLogin` line that sshd silently
ignores (first value wins), an extra UID 0 account hiding in
`/etc/passwd`, a world-readable `/etc/shadow`, `ip_forward` left on.
Checking these by eye across four different file formats is slow and
error-prone, and running a heavyweight scanner just to learn the
basics is overkill.

## What it does

Point it at a root directory; it reads whichever of these inputs
exist, runs categorized checks, and emits a JSON or Markdown report
where every finding has a severity, evidence, an explanation, and a
remediation step:

| Input (under the root) | What is checked |
| --- | --- |
| `etc/ssh/sshd_config` (or `etc/sshd_config`) | Root login, password/empty-password auth, `MaxAuthTries`, X11/TCP forwarding, host-based auth, rhosts, protocol 1, PAM, login grace time, idle timeout, duplicate directives, missing directives vs. OpenSSH defaults |
| `etc/passwd` | Extra UID 0 accounts, empty password fields, hashes stored in world-readable passwd, duplicate usernames, shared UIDs, system accounts with interactive shells, malformed lines |
| `etc/shadow` | Empty passwords, password aging (never-expires, long max age, no minimum age, short warning), orphan entries. Password values are classified, never copied into reports |
| `etc/sysctl.conf`, `etc/sysctl.d/*.conf`, or `sysctl.json` | 20 kernel/network values: IP forwarding, reverse-path filtering, ICMP redirects/source routing, SYN cookies, ASLR (`randomize_va_space`), `dmesg_restrict`, `kptr_restrict`, ptrace scope, `suid_dumpable`, protected links, unprivileged BPF, and more |
| `permissions.json` (metadata) | Mode/owner of `/etc/shadow`, `/etc/sudoers`, `sshd_config`, private keys, `authorized_keys`, world-writable files, setuid/setgid bits |

Missing files are reported as findings ("could not check"), never as
crashes and never silently assumed safe.

## Architecture / flow

```
            ┌─────────────┐   text    ┌──────────┐  typed data  ┌─────────┐
 root dir ─►│  auditor.py │──────────►│ parsers  │─────────────►│ checks  │
            │ (discovery) │           │ (pure)   │              │ (rules) │
            └─────────────┘           └──────────┘              └────┬────┘
                                                                     │ Finding[]
            ┌─────────────┐   JSON / Markdown            ┌──────────▼────┐
 stdout ◄───│   cli.py    │◄─────────────────────────────│   report.py   │
            └─────────────┘                              └───────────────┘
```

- `src/linux_hardening/parsers.py` — pure parsers per format. They
  encode real semantics: sshd's *first-value-wins* rule and `Match`
  blocks, sysctl's *last-value-wins* rule, shadow password
  classification without storing the value.
- `src/linux_hardening/checks_*.py` — one module per category
  (`ssh`, `accounts`, `sysctl`, `permissions`); each rule is a small,
  testable function returning `Finding` objects.
- `src/linux_hardening/auditor.py` — discovers inputs under the root,
  merges `sysctl.d`, handles missing/invalid inputs, and (only with
  `--system`) stats live sensitive paths.
- `src/linux_hardening/report.py` / `cli.py` — deterministic
  JSON/Markdown rendering and the command-line interface.

Python 3.11+ standard library only. No network calls, no third-party
dependencies.

## Quick start

```bash
git clone https://github.com/abdelkader-ahmedd/linux-hardening-auditor.git
cd linux-hardening-auditor

# Audit the intentionally misconfigured sample fixture:
PYTHONPATH=src python3 -m linux_hardening --root examples/sample-root --format markdown

# The hardened fixture produces zero findings:
PYTHONPATH=src python3 -m linux_hardening --root examples/hardened-root

# Audit the live system (read-only; shadow needs root to be readable):
PYTHONPATH=src python3 -m linux_hardening --system --format markdown
```

Optional install (provides the `linux-hardening-auditor` command):

```bash
pip install .
linux-hardening-auditor --root examples/sample-root --min-severity high
```

### Example

```bash
$ PYTHONPATH=src python3 -m linux_hardening --root examples/sample-root --format markdown
# Linux Hardening Audit Report

- **Root audited:** `examples/sample-root`
- **Mode:** read-only (nothing was modified)
- **Total findings:** 54
- **Heuristic score:** 0/100 (relative triage aid for this tool only; not a compliance score)

## Summary by severity

| Severity | Count |
| --- | ---: |
| critical | 7 |
| high | 7 |
| medium | 11 |
| low | 10 |
| info | 19 |
...
#### [ACC010] Extra UID 0 account: backup
- **Category:** accounts
- **Source:** `etc/passwd`
- **Evidence:** `backup: uid=0 shell=/bin/bash`
- **Why it matters:** Any account with UID 0 has full root privileges, whatever its name.
- **Remediation:** Remove the account or change its UID; investigate how it was created.
```

The sample fixture is deliberately misconfigured (root SSH login,
empty passwords, world-writable `/etc/shadow`, forwarding on, …) so
the output is deterministic. The process exits `1` when a finding at
or above `--fail-on` (default `critical`) exists, which makes it
usable as a CI gate over a checked-in fixture.

Useful flags (`--help` for all):

- `--format json|markdown` — report format (JSON is the default and
  is schema-versioned for tooling).
- `--checks ssh,accounts` — run only some categories.
- `--min-severity high` — filter displayed findings.
- `--fail-on high|never` — exit-code threshold.
- `--output report.md` — write to a file instead of stdout.
- `--permissions-file FILE` — permission metadata from elsewhere.

### Fixture format

```
my-root/
├── etc/ssh/sshd_config
├── etc/passwd
├── etc/shadow            # fixtures: use ! / * / x placeholders, never real hashes
├── etc/sysctl.conf       # or etc/sysctl.d/*.conf, or sysctl.json {"key": value}
└── permissions.json      # {"files": [{"path": "/etc/shadow", "mode": "0640",
                          #             "owner": "root", "group": "shadow"}]}
```

## Features

- Four check categories, 60+ individual rules, each with severity,
  evidence, rationale, and remediation.
- Faithful parsing semantics (sshd first-value-wins + `Match` blocks,
  sysctl last-value-wins, `sysctl.d` merge order).
- Secret-safe by design: shadow password fields are classified
  (`empty` / `locked` / `placeholder` / `hash-present`) and the value
  itself is never stored or printed; a hash found in `passwd` is
  reported redacted.
- Deterministic output: findings are sorted by severity, then
  category and check ID, so reports diff cleanly in version control.
- Heuristic 0–100 score for comparing two runs of this tool — clearly
  labeled as a triage aid, not a compliance score.
- Graceful degradation: missing or malformed inputs become findings.

## Security model / threat model

- **Read-only:** the tool only reads files under the chosen root (and,
  with `--system`, stats a fixed list of sensitive paths). It never
  modifies configs, accounts, permissions, or sysctl values;
  remediation text is advice for a human to apply and verify.
- **No execution, no network:** audited files are parsed as text,
  never executed, sourced, or fetched. There are no external calls.
- **Untrusted input:** fixtures may come from another machine and are
  treated as hostile text — parsers don't raise on malformed lines,
  and report evidence never includes password-field values.
- **Scope limits:** this is a configuration review aid. It cannot see
  running processes, loaded kernel values (only config files, unless
  you provide them), PAM stack behavior, firewall state, or whether a
  "hardened" setting is actually in effect (e.g. sshd `Include`
  directives and per-user `Match` overrides are out of scope).

## Limitations

- `sshd_config` `Include` files are not followed; `Match` block
  contents are counted but not evaluated.
- Sysctl checks read config files, not `/proc/sys`; a value can be
  correct on disk and different at runtime (or vice versa).
- Permission checks rely on `permissions.json` metadata for fixtures;
  only `--system` stats real files, and only a fixed sensitive list.
- Severity assignments are the author's judgment for a typical
  server; routers, jump hosts, and containers legitimately differ
  (e.g. `ip_forward` on a NAT host).
- No package, service, firewall, SELinux/AppArmor, or TLS checks yet.

## Roadmap

- Follow sshd `Include` directives and evaluate simple `Match` blocks.
- Optional `/proc/sys` comparison when auditing `--system`.
- More categories: sudoers content, cron files, systemd service
  hardening flags, world-writable directory scan (bounded).
- SARIF output for code-scanning dashboards.
- Per-check suppression file with documented exceptions.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

63 tests cover parser semantics (first/last-value-wins, `Match`
blocks, redaction), rule thresholds, missing/invalid inputs,
determinism, read-only behavior, and CLI exit codes.

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 Abdelkader Ahmed.
