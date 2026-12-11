#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Root-level compatibility entry point for the consultation library.

The implementation lives in :mod:`minidump.consult`; this file allows
``import consult`` from the repository root and ``python consult.py ...``.
"""

from minidump.consult import *  # noqa: F401,F403
from minidump.consult import main

if __name__ == "__main__":
    raise SystemExit(main())
