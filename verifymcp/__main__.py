"""Allow running via `python -m verifymcp`."""

from verifymcp.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
