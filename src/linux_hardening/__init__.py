"""Read-only Linux hardening auditor.

Audits a fixture root directory (or, explicitly, the live system root)
for common SSH, account, sysctl, and file-permission misconfigurations.
It never modifies anything it inspects and never makes network calls.
"""

from .models import Finding, Report, Severity

__all__ = ["Finding", "Report", "Severity"]
__version__ = "0.1.0"
