# -*- coding: utf-8 -*-
"""Alternative import name for :mod:`minidump.consult`."""

from minidump.consult import *  # noqa: F401,F403
from minidump.consult import ConsultLibrary as ConsultLib  # noqa: F401
from minidump.consult import main  # noqa: F401

if __name__ == "__main__":
    raise SystemExit(main())
