#!/usr/bin/env python3
"""Root-level compatibility entry point for the Minidump delta interface.

The implementation lives in :mod:`minidump.delta`; this file allows
``import delta`` from the repository root and ``python delta.py ...``.
"""

from minidump.delta import *  # noqa: F401,F403
from minidump.delta import main

if __name__ == "__main__":
    raise SystemExit(main())
