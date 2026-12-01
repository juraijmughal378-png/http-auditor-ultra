"""Entry point: ``python -m http_auditor_ultra <target> [options]``."""

from __future__ import annotations

import sys

from http_auditor_ultra.cli import main

__all__ = ["main"]

if __name__ == "__main__":
    sys.exit(main())
