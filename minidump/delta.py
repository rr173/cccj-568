# -*- coding: utf-8 -*-
"""Minidump cross-generation binary delta transfer.

This module implements a small, strict binary update format for two Windows
Minidumps from the same process lineage.  The delta is organized by virtual
address ranges rather than by raw file offsets, so identical process memory is
recognized even when:

* the same VA range is stored at different file RVAs in the two dumps;
* one dump stores a range as one contiguous memory segment while the other
  splits it into several ``MINIDUMP_MEMORY_DESCRIPTOR`` entries;
* the surrounding streams/header layout changes.

The update contains literal bytes only for new/changed target ranges and
non-memory file gaps.  Unchanged VA blocks are references that the receiver
verifies against its local old dump with SHA-256.  If a receiver's old copy has
a few wrong blocks, those references are reported as a supplement request; the
collector can answer with the missing 64 KiB VA blocks.  Update and both
directions of supplement traffic are counted against the 3 MiB handoff budget.

Public entry points:

* :func:`create_update` / :func:`build_update` -- collector side;
* :func:`apply_update` / :func:`apply_update_bytes` -- receiver side;
* :func:`plan_recovery` -- inspect which old blocks can be verified;
* :func:`build_supplement` -- collector side answers a request;
* ``python -m minidump.delta ...`` -- command line interface.

The module uses only the Python standard library.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import tempfile
from bisect import bisect_right
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

__all__ = [
    "DEFAULT_BLOCK_SIZE",
    "DEFAULT_MAX_TRANSFER_BYTES",
    "UPDATE_MAGIC",
    "REQUEST_MAGIC",
    "SUPPLEMENT_MAGIC",
    "REC_REF",
    "REC_DATA",
    "REC_RAW",
    "MinidumpDeltaError",
    "MinidumpSourceError",
    "DeltaFormatError",
    "UpdateFormatError",
    "SupplementFormatError",
    "RecoveryImpossibleError",
    "QuotaExceededError",
    "MemorySegment",
    "MinidumpLayout",
    "VAMap",
    "Op",
    "Update",
    "RequestItem",
    "RecoveryRequest",
    "SupplementItem",
    "BuildStats",
    "CreateReport",
    "RecoveryPlan",
    "RestoreResult",
    "parse_minidump",
    "parse_update",
    "parse_request",
    "parse_supplement",
    "encode_update",
    "build_update",
    "build_update_ex",
    "create_update",
    "plan_recovery",
    "build_supplement_request",
    "build_supplement",
    "apply_update_bytes",
    "apply_update",
    "recover_with_collector",
    "create_supplement_file",
    "main",
]

# ---------------------------------------------------------------------------
# Constants and exceptions
# ---------------------------------------------------------------------------

DEFAULT_BLOCK_SIZE = 64 * 1024
DEFAULT_MAX_TRANSFER_BYTES = 3 * 1024 * 1024

UPDATE_MAGIC = b"MDMPD001"
REQUEST_MAGIC = b"MDMPREQ1"
SUPPLEMENT_MAGIC = b"MDMPSUP1"
PROTOCOL_VERSION = 1

REC_REF = 1      # Receiver supplies this VA range from its old dump.
REC_DATA = 2     # Literal changed/new memory bytes in the update.
REC_RAW = 3      # Literal non-memory file bytes (header/directory/streams...).

_UPDATE_HEADER = struct.Struct("<8sHHIIQ32s32sQ32sI")
UPDATE_HEADER_SIZE = _UPDATE_HEADER.size
_RECORD_HEADER = struct.Struct("<BIQQQ32s")
RECORD_HEADER_SIZE = _RECORD_HEADER.size

_EXCHANGE_HEADER = struct.Struct("<8sHH32s32sII")
EXCHANGE_HEADER_SIZE = _EXCHANGE_HEADER.size
_REQUEST_ITEM = struct.Struct("<IIQQ32s")
REQUEST_ITEM_SIZE = _REQUEST_ITEM.size
_SUPPLEMENT_ITEM = struct.Struct("<IIQQ32s")
SUPPLEMENT_ITEM_SIZE = _SUPPLEMENT_ITEM.size


class MinidumpDeltaError(Exception):
    """Base class for all minidump delta failures."""


class MinidumpSourceError(MinidumpDeltaError):
    """An input old/new file is not a usable Minidump for this tool."""


class DeltaFormatError(MinidumpDeltaError):
    """A delta container is truncated, corrupt, or declares invalid ranges."""


class UpdateFormatError(DeltaFormatError):
    """The binary update itself is malformed or out of bounds."""


class SupplementFormatError(DeltaFormatError):
    """A supplement request/response container is malformed."""


class RecoveryImpossibleError(MinidumpDeltaError):
    """The update is valid, but local evidence cannot establish the target."""

    def __init__(self, message: str, request_bytes: Optional[bytes] = None):
        super().__init__(message)
        self.request_bytes = request_bytes


class QuotaExceededError(RecoveryImpossibleError):
    """Update plus exchanged supplement traffic exceeds the handoff quota."""


# ---------------------------------------------------------------------------
# Small binary helpers
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _as_bytes(data: Union[bytes, bytearray, memoryview]) -> bytes:
    if isinstance(data, memoryview):
        return data.tobytes()
    if isinstance(data, bytearray):
        return bytes(data)
    if isinstance(data, bytes):
        return data
    raise TypeError("expected bytes-like object")


class _Reader:
    """Strict little-endian binary reader that turns overruns into errors."""

    def __init__(self, data: bytes, what: str, error_cls: type = DeltaFormatError):
        self.data = data
        self.pos = 0
        self.what = what
        self.error_cls = error_cls

    def take(self, size: int) -> bytes:
        if size < 0 or self.pos + size > len(self.data):
            have = max(0, len(self.data) - self.pos)
            raise self.error_cls(
                f"{self.what} 被截断或数据范围声明越界：需要 {size} 字节，"
                f"当前仅剩 {have} 字节"
            )
        chunk = self.data[self.pos:self.pos + size]
        self.pos += size
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    @property
    def eof(self) -> bool:
        return self.pos >= len(self.data)


class _Writer:
    def __init__(self) -> None:
        self.buf = bytearray()

    def raw(self, data: bytes) -> None:
        self.buf.extend(data)

    def u8(self, value: int) -> None:
        self.buf.extend(struct.pack("<B", value))

    def u32(self, value: int) -> None:
        self.buf.extend(struct.pack("<I", value))

    def u64(self, value: int) -> None:
        self.buf.extend(struct.pack("<Q", value))

    def bytes(self) -> bytes:
        return bytes(self.buf)


def _read_file(path: Union[str, os.PathLike[str]]) -> bytes:
    with open(os.fspath(path), "rb") as handle:
        return handle.read()


def _atomic_write(path: Union[str, os.PathLike[str]], data: bytes) -> str:
    """Write bytes atomically; an existing destination remains intact on error."""
    target = os.path.abspath(os.fspath(path))
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".minidump-delta-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


# ---------------------------------------------------------------------------
# Minimal Minidump layout parser
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MemorySegment:
    """One memory range declared by a Minidump memory list stream."""

    va: int
    size: int
    file_offset: int
    stream_type: int = 9


@dataclass(frozen=True)
class MinidumpLayout:
    size: int
    stream_count: int
    directory_rva: int
    segments: Tuple[MemorySegment, ...]

    def primary_segments(self) -> Tuple[MemorySegment, ...]:
        """Prefer Memory64List; fall back to the older MemoryList stream."""
        memory64 = tuple(s for s in self.segments if s.stream_type == 9 and s.size)
        if memory64:
            return memory64
        memory_list = tuple(s for s in self.segments if s.stream_type == 5 and s.size)
        if memory_list:
            return memory_list
        return tuple(s for s in self.segments if s.size)


def parse_minidump(data: Union[bytes, bytearray, memoryview]) -> MinidumpLayout:
    """Parse just the header/directory and memory-range declarations.

    The parser validates that every declared stream table and memory payload
    range stays inside the file.  It does not parse every Minidump stream; the
    delta itself preserves all other bytes verbatim.
    """
    raw = _as_bytes(data)
    if len(raw) < 32:
        raise MinidumpSourceError("Minidump 文件短于 32 字节头部，无法识别")
    if raw[:4] != b"MDMP":
        raise MinidumpSourceError(
            "文件签名不是标准 Minidump 签名 'MDMP'（磁盘上为 4D 44 4D 50）"
        )

    stream_count = struct.unpack_from("<I", raw, 8)[0]
    directory_rva = struct.unpack_from("<I", raw, 12)[0]
    if stream_count > 1_000_000:
        raise MinidumpSourceError(f"Minidump 流数量异常: {stream_count}")
    directory_end = directory_rva + stream_count * 12
    if directory_rva > len(raw) or directory_end > len(raw):
        raise MinidumpSourceError(
            f"流目录越界: rva={directory_rva:#x}, count={stream_count}, "
            f"file_size={len(raw)}"
        )

    segments: List[MemorySegment] = []
    for index in range(stream_count):
        entry_offset = directory_rva + index * 12
        try:
            stream_type, data_size, location_rva = struct.unpack_from(
                "<III", raw, entry_offset
            )
        except struct.error as exc:
            raise MinidumpSourceError(f"第 {index} 个流目录项无法解析") from exc

        if location_rva > len(raw) or data_size > len(raw) - location_rva:
            raise MinidumpSourceError(
                f"流 {index} (type={stream_type}) 的位置声明越界: "
                f"rva={location_rva:#x}, size={data_size}, file_size={len(raw)}"
            )

        if stream_type == 5:  # MemoryListStream
            if data_size < 4:
                raise MinidumpSourceError("MemoryListStream 长度小于 4 字节")
            range_count = struct.unpack_from("<I", raw, location_rva)[0]
            table_end = location_rva + 4 + range_count * 16
            if table_end > location_rva + data_size or table_end > len(raw):
                raise MinidumpSourceError("MemoryListStream 描述符表声明越界")
            for j in range(range_count):
                descriptor = location_rva + 4 + j * 16
                va, memory_size, memory_rva = struct.unpack_from("<QII", raw, descriptor)
                if memory_size:
                    if memory_rva > len(raw) or memory_rva + memory_size > len(raw):
                        raise MinidumpSourceError(
                            f"MemoryList 内存范围越界: va={va:#x}, "
                            f"rva={memory_rva:#x}, size={memory_size}"
                        )
                    segments.append(MemorySegment(va, memory_size, memory_rva, 5))

        elif stream_type == 9:  # Memory64ListStream
            if data_size < 16:
                raise MinidumpSourceError("Memory64ListStream 长度小于 16 字节")
            range_count, base_rva = struct.unpack_from("<QQ", raw, location_rva)
            table_end = location_rva + 16 + range_count * 16
            if table_end > location_rva + data_size or table_end > len(raw):
                raise MinidumpSourceError("Memory64ListStream 描述符表声明越界")
            cursor = base_rva
            for j in range(range_count):
                descriptor = location_rva + 16 + j * 16
                va, memory_size = struct.unpack_from("<QQ", raw, descriptor)
                if memory_size:
                    if cursor > len(raw) or cursor + memory_size > len(raw):
                        raise MinidumpSourceError(
                            f"Memory64 内存范围越界: va={va:#x}, "
                            f"rva={cursor:#x}, size={memory_size}"
                        )
                    segments.append(MemorySegment(va, memory_size, cursor, 9))
                    cursor += memory_size

    return MinidumpLayout(
        size=len(raw),
        stream_count=stream_count,
        directory_rva=directory_rva,
        segments=tuple(segments),
    )


class VAMap:
    """Read bytes from a Minidump's virtual address space.

    A requested VA interval may cross several contiguous (or adjacent) memory
    segments.  File offsets are never assumed to equal virtual addresses.
    """

    def __init__(self, data: bytes, segments: Sequence[MemorySegment]):
        self.data = data
        self.segments = tuple(sorted(segments, key=lambda s: (s.va, s.file_offset)))
        self.starts = [s.va for s in self.segments]

    def read(self, va: int, length: int) -> Optional[bytes]:
        if length == 0:
            return b""
        if va < 0 or length < 0 or va + length > 0x1_0000_0000_0000:
            return None

        # The latest segment starting at or before va is the only normal
        # candidate containing va; scanning forward also handles adjacent
        # segments that together cover the requested interval.
        first = bisect_right(self.starts, va) - 1
        if first < 0:
            first = 0

        pos = va
        remaining = length
        parts: List[bytes] = []
        end_va = va + length

        for segment in self.segments[first:]:
            if remaining == 0:
                break
            segment_end = segment.va + segment.size
            if segment.va >= end_va and segment.va > pos:
                break
            if segment_end <= pos:
                continue
            if segment.va > pos:
                return None  # Hole in the declared virtual memory coverage.

            overlap_start = max(pos, segment.va)
            overlap_end = min(pos + remaining, segment_end)
            if overlap_end <= overlap_start:
                continue

            file_start = segment.file_offset + (overlap_start - segment.va)
            take = overlap_end - overlap_start
            if file_start < 0 or file_start + take > len(self.data):
                return None
            parts.append(self.data[file_start:file_start + take])
            consumed = overlap_end - overlap_start
            pos += consumed
            remaining -= consumed

        if remaining:
            return None
        return b"".join(parts)


# ---------------------------------------------------------------------------
# Update container
# ---------------------------------------------------------------------------

@dataclass
class Op:
    op_id: int
    tag: int
    dest: int
    length: int
    va: int
    digest: bytes
    payload: bytes = b""


@dataclass
class Update:
    target_size: int
    target_sha: bytes
    old_sha: bytes
    block_size: int
    ops: List[Op]
    version: int = PROTOCOL_VERSION
    header_size: int = UPDATE_HEADER_SIZE
    flags: int = 0
    body_sha: bytes = b""
    body_length: int = 0
    file_sha: bytes = b""


@dataclass
class RequestItem:
    op_id: int
    va: int
    length: int
    digest: bytes


@dataclass
class RecoveryRequest:
    update_file_sha: bytes
    update_body_sha: bytes
    items: List[RequestItem]


@dataclass
class SupplementItem:
    op_id: int
    va: int
    length: int
    digest: bytes
    data: bytes


def encode_update(
    target_size: int,
    target_sha: bytes,
    old_sha: bytes,
    block_size: int,
    ops: Sequence[Op],
    flags: int = 0,
) -> bytes:
    """Serialize an update.  This is also used by tests to craft bad ranges."""
    body = _Writer()
    for op in ops:
        if len(op.digest) != 32:
            raise ValueError("operation digest must be SHA-256")
        body.raw(
            _RECORD_HEADER.pack(
                op.tag, op.op_id, op.dest, op.length, op.va, op.digest
            )
        )
        if op.tag in (REC_DATA, REC_RAW):
            if len(op.payload) != op.length:
                raise ValueError("payload length does not match operation length")
            body.raw(op.payload)
        elif op.tag == REC_REF:
            if op.payload:
                raise ValueError("REF operations must not contain payload")
        else:
            raise ValueError(f"unknown operation tag: {op.tag}")

    body_bytes = body.bytes()
    header = _UPDATE_HEADER.pack(
        UPDATE_MAGIC,
        PROTOCOL_VERSION,
        UPDATE_HEADER_SIZE,
        block_size,
        flags,
        target_size,
        target_sha,
        old_sha,
        len(body_bytes),
        _sha256(body_bytes),
        0,
    )
    return header + body_bytes


def parse_update(data: Union[bytes, bytearray, memoryview]) -> Update:
    """Parse and strictly validate an update binary."""
    raw = _as_bytes(data)
    if len(raw) < UPDATE_HEADER_SIZE:
        raise UpdateFormatError(
            f"更新头部截断：至少需要 {UPDATE_HEADER_SIZE} 字节，实际 {len(raw)}"
        )

    try:
        (
            magic,
            version,
            header_size,
            block_size,
            flags,
            target_size,
            target_sha,
            old_sha,
            body_length,
            body_sha,
            _reserved,
        ) = _UPDATE_HEADER.unpack_from(raw, 0)
    except struct.error as exc:
        raise UpdateFormatError("更新头部字段无法解析") from exc

    if magic != UPDATE_MAGIC:
        raise UpdateFormatError("更新魔数不匹配，不是本工具生成的二进制更新")
    if version != PROTOCOL_VERSION or header_size != UPDATE_HEADER_SIZE:
        raise UpdateFormatError(f"不支持的更新协议版本/头部长度: {version}/{header_size}")
    if target_size <= 0 or block_size <= 0:
        raise UpdateFormatError("更新头部中的目标大小或块大小非法")
    if len(target_sha) != 32 or len(old_sha) != 32 or len(body_sha) != 32:
        raise UpdateFormatError("更新头部摘要长度非法")

    expected_length = UPDATE_HEADER_SIZE + body_length
    if len(raw) < expected_length:
        raise UpdateFormatError(
            f"更新正文截断：头部声明正文 {body_length} 字节，"
            f"整个更新应为 {expected_length} 字节，实际 {len(raw)} 字节"
        )
    if len(raw) > expected_length:
        raise UpdateFormatError(
            f"更新包含声明长度之外的 {len(raw) - expected_length} 个尾部字节"
        )

    body = raw[UPDATE_HEADER_SIZE:expected_length]
    if _sha256(body) != body_sha:
        raise UpdateFormatError("更新正文 SHA-256 校验失败；文件可能被截断或损坏")

    reader = _Reader(body, "更新记录", UpdateFormatError)
    ops: List[Op] = []
    cursor = 0

    while not reader.eof:
        try:
            fixed = reader.take(RECORD_HEADER_SIZE)
            tag, op_id, dest, length, va, digest = _RECORD_HEADER.unpack(fixed)
        except struct.error as exc:
            raise UpdateFormatError("更新记录头部无法解析") from exc

        if tag not in (REC_REF, REC_DATA, REC_RAW):
            raise UpdateFormatError(f"记录 op={op_id} 的类型标记非法: {tag}")
        if length == 0:
            raise UpdateFormatError(f"记录 op={op_id} 的长度为 0")
        if dest > target_size or length > target_size - dest:
            raise UpdateFormatError(
                f"记录 op={op_id} 的数据范围声明越界: "
                f"dest={dest:#x}, length={length}, target_size={target_size}"
            )
        if op_id != len(ops):
            raise UpdateFormatError(
                f"记录编号不连续或重复: 收到 op_id={op_id}，期望 {len(ops)}"
            )
        if dest != cursor:
            raise UpdateFormatError(
                f"记录 op={op_id} 未按目标文件的连续偏移排列: "
                f"dest={dest:#x}, expected_cursor={cursor:#x}"
            )

        payload = b""
        if tag in (REC_DATA, REC_RAW):
            payload = reader.take(length)
            if _sha256(payload) != digest:
                raise UpdateFormatError(f"记录 op={op_id} 的载荷 SHA-256 校验失败")

        ops.append(Op(op_id, tag, dest, length, va, digest, payload))
        cursor += length

    if reader.pos != len(body):
        raise UpdateFormatError("更新记录区存在未解析字节")
    if cursor != target_size:
        raise UpdateFormatError(
            f"更新操作合计覆盖 {cursor} 字节，但声明目标文件大小为 {target_size}"
        )

    return Update(
        target_size=target_size,
        target_sha=target_sha,
        old_sha=old_sha,
        block_size=block_size,
        ops=ops,
        version=version,
        header_size=header_size,
        flags=flags,
        body_sha=body_sha,
        body_length=body_length,
        file_sha=_sha256(raw),
    )


# ---------------------------------------------------------------------------
# Collector-side delta construction
# ---------------------------------------------------------------------------

@dataclass
class BuildStats:
    block_size: int
    op_count: int = 0
    ref_count: int = 0
    ref_bytes: int = 0
    data_count: int = 0
    data_payload_bytes: int = 0
    raw_bytes: int = 0
    memory_data_bytes: int = 0


def _append_payload_op(
    ops: List[Op],
    stats: BuildStats,
    op_id: int,
    dest: int,
    length: int,
    payload: bytes,
    va: int,
    tag: int,
) -> None:
    digest = _sha256(payload)
    ops.append(Op(op_id, tag, dest, length, va, digest, payload))
    stats.data_count += 1
    stats.data_payload_bytes += length
    if tag == REC_RAW:
        stats.raw_bytes += length
    else:
        stats.memory_data_bytes += length


def build_update_ex(
    old_data: Union[bytes, bytearray, memoryview],
    new_data: Union[bytes, bytearray, memoryview],
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> Tuple[bytes, BuildStats]:
    """Build an update and return ``(update_bytes, statistics)``."""
    old_raw = _as_bytes(old_data)
    new_raw = _as_bytes(new_data)
    if not isinstance(block_size, int) or block_size <= 0:
        raise ValueError("block_size must be a positive integer")

    old_layout = parse_minidump(old_raw)
    new_layout = parse_minidump(new_raw)
    old_map = VAMap(old_raw, old_layout.primary_segments())
    new_segments = sorted(
        new_layout.primary_segments(), key=lambda s: (s.file_offset, s.va)
    )

    stats = BuildStats(block_size=block_size)
    ops: List[Op] = []
    op_id = 0
    cursor = 0

    for segment in new_segments:
        segment_start = segment.file_offset
        segment_end = segment_start + segment.size
        if segment_start < cursor:
            raise MinidumpSourceError(
                "新 Minidump 的内存数据文件区间相互重叠；本增量格式要求声明区间不重叠"
            )

        if segment_start > cursor:
            gap_length = segment_start - cursor
            _append_payload_op(
                ops,
                stats,
                op_id,
                cursor,
                gap_length,
                new_raw[cursor:segment_start],
                0,
                REC_RAW,
            )
            op_id += 1

        va = segment.va
        va_end = va + segment.size
        while va < va_end:
            grid_next = (va // block_size + 1) * block_size
            chunk_va_end = min(va_end, grid_next)
            length = chunk_va_end - va
            file_offset = segment_start + (va - segment.va)
            payload = new_raw[file_offset:file_offset + length]
            if len(payload) != length:
                raise MinidumpSourceError("新 Minidump 内存载荷读取不完整")

            digest = _sha256(payload)
            old_candidate = old_map.read(va, length)
            if old_candidate is not None and _sha256(old_candidate) == digest:
                # Unchanged VA block: no payload is placed in the update.
                ops.append(Op(op_id, REC_REF, file_offset, length, va, digest, b""))
                stats.ref_count += 1
                stats.ref_bytes += length
            else:
                _append_payload_op(
                    ops,
                    stats,
                    op_id,
                    file_offset,
                    length,
                    payload,
                    va,
                    REC_DATA,
                )
            op_id += 1
            va = chunk_va_end

        cursor = segment_end

    if cursor < len(new_raw):
        _append_payload_op(
            ops,
            stats,
            op_id,
            cursor,
            len(new_raw) - cursor,
            new_raw[cursor:],
            0,
            REC_RAW,
        )
        op_id += 1

    update = encode_update(
        target_size=len(new_raw),
        target_sha=_sha256(new_raw),
        old_sha=_sha256(old_raw),
        block_size=block_size,
        ops=ops,
    )
    stats.op_count = len(ops)
    return update, stats


def build_update(
    old_data: Union[bytes, bytearray, memoryview],
    new_data: Union[bytes, bytearray, memoryview],
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> bytes:
    """Build a transportable binary update from two in-memory Minidumps."""
    return build_update_ex(old_data, new_data, block_size)[0]


@dataclass
class CreateReport:
    update_path: Optional[str]
    update_bytes: int
    target_size: int
    target_sha256: str
    old_sha256: str
    block_size: int
    op_count: int
    ref_blocks: int
    ref_bytes: int
    embedded_blocks: int
    embedded_bytes: int
    raw_bytes: int
    memory_data_bytes: int
    max_transfer_bytes: Optional[int]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "update_path": self.update_path,
            "update_bytes": self.update_bytes,
            "update_mib": round(self.update_bytes / (1024 * 1024), 4),
            "target_size": self.target_size,
            "target_sha256": self.target_sha256,
            "old_sha256": self.old_sha256,
            "block_size": self.block_size,
            "op_count": self.op_count,
            "ref_blocks": self.ref_blocks,
            "ref_bytes": self.ref_bytes,
            "embedded_blocks": self.embedded_blocks,
            "embedded_bytes": self.embedded_bytes,
            "raw_bytes": self.raw_bytes,
            "memory_data_bytes": self.memory_data_bytes,
            "max_transfer_bytes": self.max_transfer_bytes,
        }


def create_update(
    old_path: Union[str, os.PathLike[str]],
    new_path: Union[str, os.PathLike[str]],
    update_path: Optional[Union[str, os.PathLike[str]]] = None,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    max_transfer_bytes: Optional[int] = DEFAULT_MAX_TRANSFER_BYTES,
) -> CreateReport:
    """Collector-side file interface.

    Reads the collector's complete old and new dumps, writes a binary update
    to ``update_path`` (when given), and returns a size/hash report.
    """
    old_data = _read_file(old_path)
    new_data = _read_file(new_path)
    update_bytes, stats = build_update_ex(old_data, new_data, block_size)

    if max_transfer_bytes is not None and len(update_bytes) > max_transfer_bytes:
        raise QuotaExceededError(
            f"生成的更新为 {len(update_bytes)} 字节，超过单次交接额度 "
            f"{max_transfer_bytes} 字节；请缩小场景或调整分块策略"
        )

    written_path: Optional[str] = None
    if update_path is not None:
        written_path = _atomic_write(update_path, update_bytes)

    return CreateReport(
        update_path=written_path,
        update_bytes=len(update_bytes),
        target_size=len(new_data),
        target_sha256=_sha256_hex(new_data),
        old_sha256=_sha256_hex(old_data),
        block_size=block_size,
        op_count=stats.op_count,
        ref_blocks=stats.ref_count,
        ref_bytes=stats.ref_bytes,
        embedded_blocks=stats.data_count,
        embedded_bytes=stats.data_payload_bytes,
        raw_bytes=stats.raw_bytes,
        memory_data_bytes=stats.memory_data_bytes,
        max_transfer_bytes=max_transfer_bytes,
    )


# ---------------------------------------------------------------------------
# Supplement request/response protocol
# ---------------------------------------------------------------------------

def build_supplement_request(update: Update, missing_ops: Sequence[Op]) -> bytes:
    """Serialize a receiver->collector request for unresolved REF blocks."""
    header = _EXCHANGE_HEADER.pack(
        REQUEST_MAGIC,
        PROTOCOL_VERSION,
        EXCHANGE_HEADER_SIZE,
        update.file_sha,
        update.body_sha,
        len(missing_ops),
        0,
    )
    parts = [header]
    for op in missing_ops:
        parts.append(
            _REQUEST_ITEM.pack(op.op_id, 0, op.va, op.length, op.digest)
        )
    return b"".join(parts)


def parse_request(data: Union[bytes, bytearray, memoryview]) -> RecoveryRequest:
    raw = _as_bytes(data)
    if len(raw) < EXCHANGE_HEADER_SIZE:
        raise SupplementFormatError(
            f"补充请求头部截断：需要 {EXCHANGE_HEADER_SIZE}，实际 {len(raw)}"
        )
    try:
        magic, version, header_size, update_file_sha, update_body_sha, count, _r = (
            _EXCHANGE_HEADER.unpack_from(raw, 0)
        )
    except struct.error as exc:
        raise SupplementFormatError("补充请求头部无法解析") from exc

    if magic != REQUEST_MAGIC or version != PROTOCOL_VERSION:
        raise SupplementFormatError("补充请求魔数或版本不匹配")
    if header_size != EXCHANGE_HEADER_SIZE:
        raise SupplementFormatError("补充请求头部长度不支持")

    reader = _Reader(raw[EXCHANGE_HEADER_SIZE:], "补充请求条目", SupplementFormatError)
    items: List[RequestItem] = []
    seen_ids = set()
    for _ in range(count):
        try:
            fixed = reader.take(REQUEST_ITEM_SIZE)
            op_id, _reserved, va, length, digest = _REQUEST_ITEM.unpack(fixed)
        except struct.error as exc:
            raise SupplementFormatError("补充请求条目无法解析") from exc
        if length == 0 or len(digest) != 32 or op_id in seen_ids:
            raise SupplementFormatError("补充请求条目非法或 op_id 重复")
        seen_ids.add(op_id)
        items.append(RequestItem(op_id, va, length, digest))

    if not reader.eof:
        raise SupplementFormatError("补充请求包含多余字节")
    return RecoveryRequest(update_file_sha, update_body_sha, items)


def build_supplement(
    old_data: Union[bytes, bytearray, memoryview],
    request_data: Union[bytes, bytearray, memoryview],
) -> bytes:
    """Collector-side answer: extract requested VA blocks from its old dump.

    Each returned block is hash-checked against the digest carried by the
    request, which is the target new-block digest embedded in the update.
    """
    old_raw = _as_bytes(old_data)
    request_raw = _as_bytes(request_data)
    request = parse_request(request_raw)

    old_layout = parse_minidump(old_raw)
    old_map = VAMap(old_raw, old_layout.primary_segments())

    body = _Writer()
    items: List[SupplementItem] = []
    for item in request.items:
        data = old_map.read(item.va, item.length)
        if data is None or _sha256(data) != item.digest:
            raise RecoveryImpossibleError(
                f"采集端旧件无法提供并验证请求块 op={item.op_id} "
                f"va={item.va:#x} length={item.length}"
            )
        body.raw(
            _SUPPLEMENT_ITEM.pack(
                item.op_id, 0, item.va, item.length, item.digest
            )
        )
        body.raw(data)
        items.append(
            SupplementItem(item.op_id, item.va, item.length, item.digest, data)
        )

    body_bytes = body.bytes()
    header = _EXCHANGE_HEADER.pack(
        SUPPLEMENT_MAGIC,
        PROTOCOL_VERSION,
        EXCHANGE_HEADER_SIZE,
        _sha256(request_raw),
        _sha256(body_bytes),
        len(items),
        0,
    )
    return header + body_bytes


def parse_supplement(
    data: Union[bytes, bytearray, memoryview],
    request_bytes: Optional[bytes] = None,
) -> List[SupplementItem]:
    """Parse and verify a collector->receiver supplement bundle."""
    raw = _as_bytes(data)
    if len(raw) < EXCHANGE_HEADER_SIZE:
        raise SupplementFormatError(
            f"补充数据头部截断：需要 {EXCHANGE_HEADER_SIZE}，实际 {len(raw)}"
        )
    try:
        magic, version, header_size, binding_sha, body_sha, count, _r = (
            _EXCHANGE_HEADER.unpack_from(raw, 0)
        )
    except struct.error as exc:
        raise SupplementFormatError("补充数据头部无法解析") from exc

    if magic != SUPPLEMENT_MAGIC or version != PROTOCOL_VERSION:
        raise SupplementFormatError("补充数据魔数或版本不匹配")
    if header_size != EXCHANGE_HEADER_SIZE:
        raise SupplementFormatError("补充数据头部长度不支持")

    body = raw[EXCHANGE_HEADER_SIZE:]
    if _sha256(body) != body_sha:
        raise SupplementFormatError("补充数据正文 SHA-256 校验失败")
    if request_bytes is not None and binding_sha != _sha256(request_bytes):
        raise SupplementFormatError("补充数据与当前恢复请求的哈希不绑定")

    reader = _Reader(body, "补充数据条目", SupplementFormatError)
    items: List[SupplementItem] = []
    seen_ids = set()
    for _ in range(count):
        try:
            fixed = reader.take(SUPPLEMENT_ITEM_SIZE)
            op_id, _reserved, va, length, digest = _SUPPLEMENT_ITEM.unpack(fixed)
        except struct.error as exc:
            raise SupplementFormatError("补充数据条目头部无法解析") from exc
        if length == 0 or len(digest) != 32 or op_id in seen_ids:
            raise SupplementFormatError("补充数据条目非法或 op_id 重复")
        seen_ids.add(op_id)
        payload = reader.take(length)
        if _sha256(payload) != digest:
            raise SupplementFormatError(f"补充块 op={op_id} 的 SHA-256 校验失败")
        items.append(SupplementItem(op_id, va, length, digest, payload))

    if not reader.eof:
        raise SupplementFormatError("补充数据包含多余字节")
    return items


def create_supplement_file(
    old_path: Union[str, os.PathLike[str]],
    request_path: Union[str, os.PathLike[str]],
    supplement_path: Optional[Union[str, os.PathLike[str]]] = None,
) -> bytes:
    old_data = _read_file(old_path)
    request_data = _read_file(request_path)
    supplement = build_supplement(old_data, request_data)
    if supplement_path is not None:
        _atomic_write(supplement_path, supplement)
    return supplement


# ---------------------------------------------------------------------------
# Receiver-side recovery
# ---------------------------------------------------------------------------

@dataclass
class RecoveryPlan:
    update: Update
    request: bytes
    missing: List[Op]
    total_refs: int
    matched_refs: int
    matched_bytes: int

    @property
    def missing_bytes(self) -> int:
        return sum(op.length for op in self.missing)


def plan_recovery(
    old_data: Union[bytes, bytearray, memoryview],
    update_data: Union[bytes, bytearray, memoryview],
) -> RecoveryPlan:
    """Determine which REF blocks the local old dump can verify.

    The returned request can be sent to the collector.  This function never
    writes a new Minidump.
    """
    old_raw = _as_bytes(old_data)
    update = parse_update(update_data)

    old_map: Optional[VAMap] = None
    try:
        old_layout = parse_minidump(old_raw)
        old_map = VAMap(old_raw, old_layout.primary_segments())
    except MinidumpSourceError:
        old_map = None

    missing: List[Op] = []
    total_refs = 0
    matched_refs = 0
    matched_bytes = 0

    for op in update.ops:
        if op.tag != REC_REF:
            continue
        total_refs += 1
        candidate = old_map.read(op.va, op.length) if old_map is not None else None
        if candidate is not None and _sha256(candidate) == op.digest:
            matched_refs += 1
            matched_bytes += op.length
        else:
            missing.append(op)

    request = build_supplement_request(update, missing)
    return RecoveryPlan(update, request, missing, total_refs, matched_refs, matched_bytes)


@dataclass
class RestoreResult:
    data: bytes
    output_path: Optional[str]
    target_size: int
    target_sha256: str
    update_bytes: int
    request_bytes: int
    supplement_bytes: int
    total_wire_bytes: int
    quota_bytes: Optional[int]
    total_refs: int
    ref_reused: int
    ref_supplemented: int
    reused_bytes: int
    supplemented_bytes: int
    embedded_bytes: int
    exchange_used: bool

    def as_dict(self) -> Dict[str, Any]:
        return {
            "output_path": self.output_path,
            "target_size": self.target_size,
            "target_sha256": self.target_sha256,
            "update_bytes": self.update_bytes,
            "request_bytes": self.request_bytes,
            "supplement_bytes": self.supplement_bytes,
            "total_wire_bytes": self.total_wire_bytes,
            "total_wire_mib": round(self.total_wire_bytes / (1024 * 1024), 4),
            "quota_bytes": self.quota_bytes,
            "total_refs": self.total_refs,
            "ref_reused": self.ref_reused,
            "ref_supplemented": self.ref_supplemented,
            "reused_bytes": self.reused_bytes,
            "supplemented_bytes": self.supplemented_bytes,
            "embedded_bytes": self.embedded_bytes,
            "exchange_used": self.exchange_used,
        }


def apply_update_bytes(
    old_data: Union[bytes, bytearray, memoryview],
    update_data: Union[bytes, bytearray, memoryview],
    *,
    supplement_data: Optional[Union[bytes, bytearray, memoryview]] = None,
    supplement_provider: Optional[Callable[[bytes], bytes]] = None,
    max_total_bytes: Optional[int] = DEFAULT_MAX_TRANSFER_BYTES,
    verify_minidump: bool = True,
) -> RestoreResult:
    """Reconstruct the new Minidump in memory.

    Parameters
    ----------
    old_data:
        The receiver's local old dump.  It may contain a small number of wrong
        64 KiB aligned blocks; those blocks trigger supplement requests.
    update_data:
        The complete received binary update.
    supplement_data:
        Optional complete supplement bundle produced by :func:`build_supplement`.
    supplement_provider:
        Optional callable ``provider(request_bytes) -> supplement_bytes`` for an
        interactive exchange with the collector.  It is called only when the
        local old dump cannot verify one or more REF blocks.
    max_total_bytes:
        Accounting cap for update + request + supplement bytes.  The default is
        the station's 3 MiB handoff limit.
    verify_minidump:
        Run the built-in structural range parser on the reconstructed bytes.
    """
    old_raw = _as_bytes(old_data)
    update_raw = _as_bytes(update_data)
    update = parse_update(update_raw)  # Raises UpdateFormatError on bad input.

    update_bytes = len(update_raw)
    if max_total_bytes is not None and update_bytes > max_total_bytes:
        raise QuotaExceededError(
            f"更新本身为 {update_bytes} 字节，已超过 {max_total_bytes} 字节交接额度"
        )

    try:
        old_layout = parse_minidump(old_raw)
        old_map: Optional[VAMap] = VAMap(old_raw, old_layout.primary_segments())
    except MinidumpSourceError:
        old_map = None

    output = bytearray(update.target_size)
    embedded_bytes = 0
    reused_bytes = 0
    supplemented_bytes = 0
    ref_reused = 0
    ref_supplemented = 0
    total_refs = 0
    missing: List[Op] = []

    for op in update.ops:
        if op.tag in (REC_DATA, REC_RAW):
            output[op.dest:op.dest + op.length] = op.payload
            embedded_bytes += op.length
            continue

        total_refs += 1
        candidate = old_map.read(op.va, op.length) if old_map is not None else None
        if candidate is not None and _sha256(candidate) == op.digest:
            output[op.dest:op.dest + op.length] = candidate
            reused_bytes += op.length
            ref_reused += 1
        else:
            # Do not copy unverified local bytes.  Remember the exact block.
            missing.append(op)

    request_bytes = 0
    supplement_bytes = 0
    exchange_used = False

    if missing:
        request = build_supplement_request(update, missing)
        request_bytes = len(request)

        if supplement_data is not None:
            supplement_raw = _as_bytes(supplement_data)
        elif supplement_provider is not None:
            produced = supplement_provider(request)
            if produced is None:
                raise RecoveryImpossibleError("补充数据提供方没有返回任何数据")
            supplement_raw = _as_bytes(produced)
        else:
            raise RecoveryImpossibleError(
                f"无法恢复：{len(missing)} 个共同内存块无法由接收端旧件验证"
                f"（合计 {sum(op.length for op in missing)} 字节）。"
                "请使用 plan_recovery 生成请求，并由采集端 build_supplement 提供补充数据；"
                "在证据补齐前不会交付新文件。",
                request_bytes=request,
            )

        supplement_bytes = len(supplement_raw)
        total_wire = update_bytes + request_bytes + supplement_bytes
        if max_total_bytes is not None and total_wire > max_total_bytes:
            raise QuotaExceededError(
                f"更新与双向补充数据合计 {total_wire} 字节，超过 "
                f"{max_total_bytes} 字节交接额度；无法在本次交接内确认新原件"
            )

        items = parse_supplement(supplement_raw, request_bytes=request)
        if len(items) != len(missing):
            raise SupplementFormatError(
                f"补充数据包含 {len(items)} 个块，但请求了 {len(missing)} 个块"
            )
        by_id: Dict[int, SupplementItem] = {}
        for item in items:
            if item.op_id in by_id:
                raise SupplementFormatError(f"补充块 op={item.op_id} 重复")
            by_id[item.op_id] = item

        for op in missing:
            item = by_id.get(op.op_id)
            if item is None:
                raise RecoveryImpossibleError(
                    f"补充数据未覆盖请求块 op={op.op_id} va={op.va:#x}"
                )
            if item.length != op.length or item.digest != op.digest:
                raise RecoveryImpossibleError(
                    f"补充块 op={op.op_id} 的长度或摘要与更新声明不一致"
                )
            # parse_supplement already checked item.data's SHA-256.
            output[op.dest:op.dest + op.length] = item.data
            supplemented_bytes += op.length
            ref_supplemented += 1
        exchange_used = True
    else:
        total_wire = update_bytes

    restored = bytes(output)
    if _sha256(restored) != update.target_sha:
        raise UpdateFormatError(
            "重建结果的 SHA-256 与更新头部声明的新原件摘要不一致；拒绝交付"
        )

    if verify_minidump:
        try:
            parse_minidump(restored)
        except MinidumpSourceError as exc:
            raise UpdateFormatError(f"重建结果未通过 Minidump 结构校验: {exc}") from exc

    return RestoreResult(
        data=restored,
        output_path=None,
        target_size=update.target_size,
        target_sha256=_sha256_hex(restored),
        update_bytes=update_bytes,
        request_bytes=request_bytes,
        supplement_bytes=supplement_bytes,
        total_wire_bytes=total_wire,
        quota_bytes=max_total_bytes,
        total_refs=total_refs,
        ref_reused=ref_reused,
        ref_supplemented=ref_supplemented,
        reused_bytes=reused_bytes,
        supplemented_bytes=supplemented_bytes,
        embedded_bytes=embedded_bytes,
        exchange_used=exchange_used,
    )


def apply_update(
    old_path: Union[str, os.PathLike[str]],
    update_path: Union[str, os.PathLike[str]],
    output_path: Optional[Union[str, os.PathLike[str]]] = None,
    *,
    supplement_path: Optional[Union[str, os.PathLike[str]]] = None,
    supplement_data: Optional[Union[bytes, bytearray, memoryview]] = None,
    supplement_provider: Optional[Callable[[bytes], bytes]] = None,
    max_total_bytes: Optional[int] = DEFAULT_MAX_TRANSFER_BYTES,
    verify_minidump: bool = True,
) -> RestoreResult:
    """Receiver-side file interface.

    On success and when ``output_path`` is provided, the reconstructed bytes
    are written atomically.  On any failure the destination path is not
    replaced; an existing output file is left untouched.
    """
    old_data = _read_file(old_path)
    update_data = _read_file(update_path)
    if supplement_path is not None:
        supplement_data = _read_file(supplement_path)

    result = apply_update_bytes(
        old_data,
        update_data,
        supplement_data=supplement_data,
        supplement_provider=supplement_provider,
        max_total_bytes=max_total_bytes,
        verify_minidump=verify_minidump,
    )

    written_path: Optional[str] = None
    if output_path is not None:
        written_path = _atomic_write(output_path, result.data)

    return replace(result, output_path=written_path)


def recover_with_collector(
    receiver_old_path: Union[str, os.PathLike[str]],
    update_path: Union[str, os.PathLike[str]],
    output_path: Union[str, os.PathLike[str]],
    collector_old_path: Union[str, os.PathLike[str]],
    *,
    max_total_bytes: Optional[int] = DEFAULT_MAX_TRANSFER_BYTES,
    verify_minidump: bool = True,
) -> RestoreResult:
    """Convenience wrapper for an in-process collector/receiver exchange.

    In a real deployment the ``supplement_provider`` callback would serialize
    the request over the consultation link and call the collector's
    :func:`build_supplement`; this helper performs that exchange locally using
    the collector's complete old dump.
    """
    collector_old_data = _read_file(collector_old_path)

    def provider(request_bytes: bytes) -> bytes:
        return build_supplement(collector_old_data, request_bytes)

    return apply_update(
        receiver_old_path,
        update_path,
        output_path,
        supplement_provider=provider,
        max_total_bytes=max_total_bytes,
        verify_minidump=verify_minidump,
    )


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------

def _print_report(report: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
        return
    for key, value in report.items():
        print(f"{key}: {value}")


def _build_parser() -> "argparse.ArgumentParser":  # pragma: no cover - CLI glue
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m minidump.delta",
        description="Use an old and a new Windows Minidump to create/apply a "
        "compact VA-aware binary delta.",
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="collector: OLD NEW UPDATE")
    p_create.add_argument("old")
    p_create.add_argument("new")
    p_create.add_argument("update")
    p_create.add_argument("--block-size", type=int, default=DEFAULT_BLOCK_SIZE)
    p_create.add_argument(
        "--max-bytes", type=int, default=DEFAULT_MAX_TRANSFER_BYTES,
        help="maximum update size in bytes (default: 3 MiB)",
    )

    p_plan = sub.add_parser("plan", help="receiver: write a supplement request")
    p_plan.add_argument("old")
    p_plan.add_argument("update")
    p_plan.add_argument("request")

    p_sup = sub.add_parser("supplement", help="collector: answer a request")
    p_sup.add_argument("old")
    p_sup.add_argument("request")
    p_sup.add_argument("supplement")

    p_apply = sub.add_parser("apply", help="receiver: apply update and write new .dmp")
    p_apply.add_argument("old")
    p_apply.add_argument("update")
    p_apply.add_argument("output")
    p_apply.add_argument("--supplement", help="supplement bundle from collector")
    p_apply.add_argument(
        "--max-bytes", type=int, default=DEFAULT_MAX_TRANSFER_BYTES,
        help="maximum update+request+supplement bytes (default: 3 MiB)",
    )

    p_recover = sub.add_parser(
        "recover",
        help="local one-call receiver recovery using a collector old dump",
    )
    p_recover.add_argument("receiver_old")
    p_recover.add_argument("update")
    p_recover.add_argument("output")
    p_recover.add_argument("--collector-old", required=True)
    p_recover.add_argument(
        "--max-bytes", type=int, default=DEFAULT_MAX_TRANSFER_BYTES,
        help="maximum update+request+supplement bytes (default: 3 MiB)",
    )

    # Accept --json both before and after the subcommand.  SUPPRESS keeps a
    # subparser from overwriting a value parsed by the top-level parser.
    for subparser in (p_create, p_plan, p_sup, p_apply, p_recover):
        subparser.add_argument(
            "--json", action="store_true", default=argparse.SUPPRESS,
            help="print machine-readable JSON",
        )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Command-line entry point.  Returns a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "create":
            report = create_update(
                args.old,
                args.new,
                args.update,
                block_size=args.block_size,
                max_transfer_bytes=args.max_bytes,
            )
            if args.json:
                _print_report(report.as_dict(), True)
            else:
                print("采集端更新已生成。")
                print(f"  更新文件: {report.update_path}")
                print(
                    f"  更新大小: {report.update_bytes} 字节 "
                    f"({report.update_bytes / (1024 * 1024):.3f} MiB)"
                )
                print(f"  新原件 SHA-256: {report.target_sha256}")
                print(
                    f"  VA 复用块: {report.ref_blocks} 个 / "
                    f"{report.ref_bytes} 字节（载荷不在更新中）"
                )
                print(
                    f"  内嵌数据: {report.embedded_blocks} 条 / "
                    f"{report.embedded_bytes} 字节；其中非内存文件字节 "
                    f"{report.raw_bytes}"
                )
            return 0

        if args.command == "plan":
            plan = plan_recovery(_read_file(args.old), _read_file(args.update))
            _atomic_write(args.request, plan.request)
            if args.json:
                _print_report(
                    {
                        "request_path": os.path.abspath(args.request),
                        "request_bytes": len(plan.request),
                        "total_refs": plan.total_refs,
                        "matched_refs": plan.matched_refs,
                        "missing_refs": len(plan.missing),
                        "missing_bytes": plan.missing_bytes,
                    },
                    True,
                )
            else:
                print("恢复计划已生成。")
                print(f"  请求文件: {os.path.abspath(args.request)}")
                print(f"  请求大小: {len(plan.request)} 字节")
                print(
                    f"  本地旧件可验证: {plan.matched_refs}/{plan.total_refs} 个 VA 块"
                )
                print(
                    f"  需要补充: {len(plan.missing)} 个块 / "
                    f"{plan.missing_bytes} 字节"
                )
                if plan.missing:
                    print("  下一步: python -m minidump.delta supplement "
                          f"{args.old} {args.request} <supplement>")
            return 0

        if args.command == "supplement":
            supplement = create_supplement_file(
                args.old, args.request, args.supplement
            )
            if args.json:
                _print_report(
                    {
                        "supplement_path": os.path.abspath(args.supplement),
                        "supplement_bytes": len(supplement),
                    },
                    True,
                )
            else:
                print("采集端补充数据已生成。")
                print(f"  补充文件: {os.path.abspath(args.supplement)}")
                print(f"  补充大小: {len(supplement)} 字节")
            return 0

        if args.command == "apply":
            result = apply_update(
                args.old,
                args.update,
                args.output,
                supplement_path=args.supplement,
                max_total_bytes=args.max_bytes,
            )
            if args.json:
                _print_report(result.as_dict(), True)
            else:
                print("接收端恢复成功，新 Minidump 已逐字节写入。")
                print(f"  输出文件: {result.output_path}")
                print(f"  新 .dmp SHA-256: {result.target_sha256}")
                print(
                    f"  VA 旧件直接复用: {result.ref_reused} 块 / "
                    f"{result.reused_bytes} 字节"
                )
                print(
                    f"  补充恢复: {result.ref_supplemented} 块 / "
                    f"{result.supplemented_bytes} 字节"
                )
                print(
                    f"  更新内嵌: {result.embedded_bytes} 字节；"
                    f"传输合计 {result.total_wire_bytes} 字节"
                    + (f" / 额度 {result.quota_bytes}" if result.quota_bytes else "")
                )
            return 0

        if args.command == "recover":
            result = recover_with_collector(
                args.receiver_old,
                args.update,
                args.output,
                args.collector_old,
                max_total_bytes=args.max_bytes,
            )
            if args.json:
                _print_report(result.as_dict(), True)
            else:
                print("本地采集端补充交换完成，接收端恢复成功。")
                print(f"  输出文件: {result.output_path}")
                print(f"  新 .dmp SHA-256: {result.target_sha256}")
                print(
                    f"  直接复用 {result.ref_reused} 块；补充恢复 "
                    f"{result.ref_supplemented} 块 / {result.supplemented_bytes} 字节"
                )
                print(
                    f"  传输合计 {result.total_wire_bytes} 字节"
                    + (f" / 额度 {result.quota_bytes}" if result.quota_bytes else "")
                )
            return 0

    except UpdateFormatError as exc:
        print(f"二进制更新错误：{exc}", file=sys.stderr)
        return 3
    except SupplementFormatError as exc:
        print(f"补充数据协议错误：{exc}", file=sys.stderr)
        return 6
    except QuotaExceededError as exc:
        print(f"无法恢复（超过交接额度）：{exc}", file=sys.stderr)
        if exc.request_bytes is not None:
            print("（已生成但未发送的补充请求可通过 API/plan 流程处理）", file=sys.stderr)
        return 4
    except RecoveryImpossibleError as exc:
        print(f"无法恢复新 Minidump：{exc}", file=sys.stderr)
        return 5
    except MinidumpDeltaError as exc:
        print(f"Minidump 增量处理失败：{exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"错误：找不到文件：{exc.filename}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"文件 I/O 错误：{exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"参数错误：{exc}", file=sys.stderr)
        return 2

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
