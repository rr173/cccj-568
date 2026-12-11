#!/usr/bin/env python3
"""Convenience entry point for :mod:`minidump.delta`.

Examples
--------
python minidump_delta.py create old.dmp new.dmp update.mddelta
python minidump_delta.py plan old.dmp update.mddelta request.mddreq
python minidump_delta.py supplement old.dmp request.mddreq supplement.mddsup
python minidump_delta.py apply old.dmp update.mddelta new.dmp \
    --supplement supplement.mddsup
"""

from minidump.delta import main

if __name__ == "__main__":
    raise SystemExit(main())
