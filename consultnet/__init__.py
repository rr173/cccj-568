# -*- coding: utf-8 -*-
"""consultnet -- 会诊库网络服务与在线合流入口（仅 Python 标准库）。

三层部署形态::

    consultnet.station   会诊库网络服务（甲站/乙站各一个独立进程/容器，
                         各自挂载持久化的 ConsultLibrary 目录）
    consultnet.console   在线合流入口（值班员 Web 控制台 + 编排 API）
    consultnet.merger    合流编排：共同清单三方对照、限速复制、最终收敛、
                         乙站合并工单原子接管、甲站代理切换

存储引擎复用 ``minidump.consult.ConsultLibrary`` 的内容寻址 blob 与原子索引。
"""

__version__ = "1.0.0"

STATION_ROLE_A = "A"
STATION_ROLE_B = "B"

DEFAULT_TICKET = "WO-CONSULT-MERGE"
DEFAULT_BASELINE_VIEW = "V-BASE-COMMON"
DEFAULT_RATE_BYTES_PER_SEC = 2 * 1024 * 1024  # 合流流量上限 2 MiB/s

MERGE_JOB_PREFIX = "MJ-"
SYSTEM_VIEW_PREFIX = "SYS-MERGE-"
