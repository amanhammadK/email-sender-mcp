"""Module entrypoint for `python -m mail_outbox_mcp`."""

from __future__ import annotations

import sys

from mail_outbox_mcp.cli import main

if __name__ == "__main__":
    sys.exit(main())
