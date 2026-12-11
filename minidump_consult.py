#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convenience entry point for :mod:`minidump.consult`.

Examples
--------
python minidump_consult.py init /tmp/consult-lib
python minidump_consult.py put /tmp/consult-lib TICKET-1 exception.dmp ./exception.dmp
python minidump_consult.py save-view /tmp/consult-lib TICKET-1
python minidump_consult.py list /tmp/consult-lib TICKET-1 --view V-000001
python minidump_consult.py compact /tmp/consult-lib --json
"""

from minidump.consult import main

if __name__ == "__main__":
    raise SystemExit(main())
