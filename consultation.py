#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Root-level alias shim for :mod:`minidump.consultation`."""

from minidump.consultation import *  # noqa: F401,F403
from minidump.consult import main

if __name__ == "__main__":
    raise SystemExit(main())
