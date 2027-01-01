#!/usr/bin/env python3
"""Console script `hate_crack-tui`: the same as `hate_crack tui ...`."""

import sys

from hate_crack.main import main as _main


def main() -> int:
    sys.argv.insert(1, "tui")
    return _main() or 0


if __name__ == "__main__":
    sys.exit(main())
