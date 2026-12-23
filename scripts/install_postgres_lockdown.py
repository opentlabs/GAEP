"""Repo-local shim for `python -m scripts.install_postgres_lockdown`.

The implementation lives in gaep.tools.install_lockdown so that it also ships
with the installed package as the `gaep-install-lockdown` command.
"""

from __future__ import annotations

import sys

from gaep.tools.install_lockdown import build_parser, main

__all__ = ["build_parser", "main"]

if __name__ == "__main__":
    sys.exit(main())
