# -*- coding: utf-8 -*-
"""合流数据面的令牌桶限速器与限速读取包装。

验收要求合流流量限在 2 MiB/s。限速只作用于合流复制的原件字节
（甲站 -> 合流编排 -> 乙站 blob 库），客户批次与目录查询走各自的
常规入口，不受此限速影响。
"""

from __future__ import annotations

import threading
import time
from typing import BinaryIO, Optional

DEFAULT_CHUNK = 64 * 1024  # 64 KiB  pacing granularity


class RateLimiter:
    """令牌桶：长期平均速率不超过 ``rate_bps``，允许 ``burst`` 突发。"""

    def __init__(self, rate_bps: float, burst: Optional[int] = None):
        if rate_bps is None or rate_bps <= 0:
            raise ValueError("rate_bps 必须为正数")
        self.rate = float(rate_bps)
        self.capacity = float(burst if burst is not None else max(
            int(rate_bps // 8), DEFAULT_CHUNK))
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = threading.Lock()
        self.paced_bytes = 0
        self.wait_seconds = 0.0
        self.chunks = 0

    def take(self, n: int) -> float:
        """消费 ``n`` 个令牌，必要时阻塞；返回实际等待秒数。"""
        if n <= 0:
            return 0.0
        waited_total = 0.0
        while True:
            with self._lock:
                now = time.monotonic()
                self.tokens = min(
                    self.capacity, self.tokens + (now - self.updated) * self.rate
                )
                self.updated = now
                if self.tokens + 1e-9 >= n:
                    self.tokens -= n
                    self.paced_bytes += n
                    self.chunks += 1
                    return waited_total
                deficit = n - self.tokens
                wait = deficit / self.rate
            time.sleep(max(0.0, wait))
            waited_total += wait
            with self._lock:
                self.wait_seconds += wait

    def stats(self) -> dict:
        with self._lock:
            return {
                "rate_bps": int(self.rate),
                "burst_bytes": int(self.capacity),
                "paced_bytes": self.paced_bytes,
                "wait_seconds": round(self.wait_seconds, 6),
                "chunks": self.chunks,
                "average_paced_bps": (
                    int(self.paced_bytes / self.wait_seconds)
                    if self.wait_seconds > 1e-6 else None
                ),
            }


class ThrottledReader:
    """把任意二进制流（通常是 HTTP 响应）按小块读取并经过限速器。

    对上层（``ConsultLibrary.stage_blob``）表现为普通文件对象；
    ``read(1 MiB)`` 也只会返回至多 :data:`DEFAULT_CHUNK` 的块，
    从而让 TCP 读取节奏本身被限速，而不是先把数据读进内存再 sleep。
    """

    def __init__(self, source: BinaryIO, limiter: RateLimiter,
                 chunk_size: int = DEFAULT_CHUNK):
        self._source = source
        self._limiter = limiter
        self._chunk = int(chunk_size)
        self.total = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            wanted = self._chunk
        else:
            wanted = min(int(size), self._chunk)
        block = self._source.read(wanted)
        if not block:
            return b""
        self._limiter.take(len(block))
        self.total += len(block)
        return block

    def close(self) -> None:
        close = getattr(self._source, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> "ThrottledReader":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class LengthLimitedReader:
    """限制从 HTTP rfile 中恰好读取 ``remaining`` 字节的包装。"""

    def __init__(self, source: BinaryIO, length: int):
        self._source = source
        self._remaining = int(length)

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        if size is None or size < 0:
            wanted = self._remaining
        else:
            wanted = min(int(size), self._remaining)
        block = self._source.read(wanted)
        if not block:
            self._remaining = 0
            return b""
        self._remaining -= len(block)
        return block
