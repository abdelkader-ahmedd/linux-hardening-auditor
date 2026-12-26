"""Allow `python -m linux_hardening ...`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
