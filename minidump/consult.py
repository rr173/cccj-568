# -*- coding: utf-8 -*-
"""Local consultation library for Windows Minidump handoff batches.

The library stores ticket-scoped attachments (typically ``.dmp`` files) in a
local directory and gives two duty staff a stable, byte-identical view of the
same batch while the collector keeps replacing or correcting files.

Core properties
---------------
* A :term:`batch` registers, replaces or removes any number of attachments
  for one ticket in a single atomic commit; readers either see the whole new
  batch or the previous complete state, never a mix.
* Payload bytes live in a content-addressed blob store
  (``blobs/<sha256[:2]>/<sha256>``).  Identical originals are stored once and
  every retrieval is verified against the SHA-256 recorded at registration.
* A :term:`view` is a durable, numbered pin on one complete ticket state.
  View numbers survive other processes and restarts and stay readable until
  explicitly released.  A retained view can be restored as the ticket's
  current directory; the other retained views are unaffected.
* :meth:`ConsultLibrary.compact` reclaims every blob not reachable from the
  current ticket states or from active views, sweeps staging/index temps and
  reports the reclaimed logical length.  Live blob files are never moved or
  deleted, so lock-free readers that already opened a retained view finish
  while compaction runs.
* Metadata is one checksum-validated JSON index published with
  temp-file + fsync + atomic ``os.replace`` (plus a ``state.json.bak``).
  A process killed mid-write leaves the previous index complete; the library
  reopens, and an unconfirmed batch is simply absent (it may also be present
  wholesale if the atomic switch happened first).

Only the Python standard library is required.  Public entry points:

* :class:`ConsultLibrary` (alias :class:`ConsultStore`) -- the library handle;
* :func:`open_library` -- open/create a library directory;
* module-level convenience functions (:func:`commit_batch`,
  :func:`list_attachments`, :func:`fetch_attachment`, :func:`save_view`,
  :func:`release_view`, :func:`restore_view`, :func:`compact_library`, ...);
* ``python -m minidump.consult ...`` -- command line interface.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import signal
import stat
import tempfile
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

try:  # POSIX advisory locking; the deployment target is Linux.
    import fcntl
except ImportError:  # pragma: no cover - Windows has no fcntl
    fcntl = None  # type: ignore[assignment]


FORMAT_NAME = "minidump-consult-library"
FORMAT_VERSION = 1

STATE_FILENAME = "state.json"
STATE_BACKUP_FILENAME = "state.json.bak"
LOCK_FILENAME = "lock"
BLOBS_DIRNAME = "blobs"
TMP_DIRNAME = "tmp"
META_DIRNAME = "meta"

VIEW_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
AUTO_VIEW_PREFIX = "V-"

DEFAULT_CHUNK = 1 << 20  # 1 MiB streaming chunk
DEFAULT_LOCK_TIMEOUT = 120.0

PUT_OP_ALIASES = {
    "put", "add", "register", "upload", "write", "replace", "set", "store",
    "登记", "替换",
}
REMOVE_OP_ALIASES = {
    "remove", "delete", "drop", "rm", "unregister", "erase", "撤下", "删除",
}

Source = Union[str, os.PathLike, bytes, bytearray, memoryview, BinaryIO]
OpLike = Union["Op", Mapping[str, Any], Sequence[Any], Tuple[Any, ...]]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class ConsultError(Exception):
    """Base class for all consultation-library errors."""


class LibraryNotFound(ConsultError):
    """The library directory does not exist and creation was not requested."""

    def __init__(self, root: Union[str, Path]):
        self.root = str(root)
        super().__init__(f"会诊库不存在: {self.root}")


class ConsultCorruptError(ConsultError):
    """The on-disk index or a blob fails validation."""


class ConsultLockTimeout(ConsultError):
    """Could not acquire the library maintenance lock in time."""


class BatchValidationError(ConsultError):
    """A batch or one of its operations is invalid."""


class TicketNotFound(ConsultError):
    """No ticket with the given number exists in the library."""

    def __init__(self, ticket: Optional[str]):
        self.ticket = ticket
        super().__init__(f"工单不存在: {ticket!r}" if ticket else "库中没有任何工单")


class AttachmentNotFound(ConsultError):
    """An attachment name is absent from the requested view."""

    def __init__(self, ticket: Optional[str], name: str, view: Optional[str] = None):
        self.ticket = ticket
        self.name = name
        self.view = view
        where = f"视图 {view}" if view else f"工单 {ticket!r} 当前视图"
        super().__init__(f"{where}中没有附件 {name!r}")


class ViewNotFound(ConsultError):
    """A view number does not exist."""

    def __init__(self, view_id: str):
        self.view_id = view_id
        super().__init__(f"视图编号不存在: {view_id}")


class ViewReleased(ViewNotFound):
    """A view number was explicitly released and can no longer be opened."""

    def __init__(self, view_id: str):
        super().__init__(view_id)
        # Keep the message precise for callers catching ViewNotFound first.
        ConsultError.__init__(self, f"视图编号已释放，不可继续打开: {view_id}")


class ViewIdExists(ConsultError):
    """A caller-supplied view id is already in use."""


class BlobIntegrityError(ConsultError):
    """A retrieved blob does not match its recorded SHA-256/size."""


# ---------------------------------------------------------------------------
# Data records
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BlobRef:
    """Content address of one immutable original."""

    sha256: str
    size: int

    def as_dict(self) -> Dict[str, Any]:
        return {"sha256": self.sha256, "size": int(self.size)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BlobRef":
        sha = str(data["sha256"])
        size = int(data["size"])
        if len(sha) != 64 or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ConsultCorruptError(f"非法的 blob SHA-256: {sha!r}")
        if size < 0:
            raise ConsultCorruptError(f"非法的 blob 大小: {size}")
        return cls(sha256=sha, size=size)


@dataclass(frozen=True)
class AttachmentInfo:
    """Public metadata for one attachment in a view."""

    name: str
    size: int
    sha256: str

    def as_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "size": self.size, "sha256": self.sha256}


@dataclass
class Op:
    """One batch operation.

    Use :func:`Put` / :func:`Remove` or pass plain tuples/mappings to
    :meth:`ConsultLibrary.commit_batch`.
    """

    op: str
    name: str
    source: Optional[Source] = None

    def normalized_kind(self) -> str:
        return _normalize_op_kind(self.op)


def Put(name: str, source: Source) -> Op:
    """Create a ``put`` (register/replace) operation for ``name``."""
    return Op(op="put", name=name, source=source)


def Remove(name: str) -> Op:
    """Create a ``remove`` (撤下) operation for ``name``."""
    return Op(op="remove", name=name, source=None)


@dataclass
class ViewInfo:
    """A retained, complete view of one ticket."""

    id: str
    ticket: str
    seq: int
    created_at: str
    attachments: Dict[str, AttachmentInfo] = field(default_factory=dict)
    released: bool = False
    released_at: Optional[str] = None

    def __str__(self) -> str:  # so ``str(view)`` is the usable view number
        return self.id

    def as_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "ticket": self.ticket,
            "seq": self.seq,
            "created_at": self.created_at,
            "released": self.released,
            "released_at": self.released_at,
            "attachments": [
                self.attachments[n].as_dict() for n in sorted(self.attachments)
            ],
        }

    @classmethod
    def from_record(cls, vid: str, rec: Mapping[str, Any]) -> "ViewInfo":
        refs = rec.get("attachments") or {}
        attachments: Dict[str, AttachmentInfo] = {}
        for name, ref in refs.items():
            blob = BlobRef.from_dict(ref)
            attachments[name] = AttachmentInfo(name=name, size=blob.size, sha256=blob.sha256)
        return cls(
            id=str(rec.get("id", vid)),
            ticket=str(rec["ticket"]),
            seq=int(rec.get("seq", 0)),
            created_at=str(rec.get("created_at", "")),
            attachments=attachments,
            released=bool(rec.get("released", False)),
            released_at=rec.get("released_at"),
        )


class ViewHandle:
    """Convenience object bound to one retained view number.

    Returned by :meth:`ConsultLibrary.open_view`.  It carries the immutable
    attachment map and forwards read/export calls with the view id bound, so
    a colleague process can keep a handle to a complete historical version.
    """

    def __init__(self, library: "ConsultLibrary", info: ViewInfo):
        self._library = library
        self.info = info

    @property
    def id(self) -> str:
        return self.info.id

    @property
    def ticket(self) -> str:
        return self.info.ticket

    @property
    def seq(self) -> int:
        return self.info.seq

    @property
    def released(self) -> bool:
        return self.info.released

    def __str__(self) -> str:
        return self.info.id

    def __repr__(self) -> str:
        return f"ViewHandle({self.info.id!r}, ticket={self.info.ticket!r})"

    def as_dict(self) -> Dict[str, Any]:
        return self.info.as_dict()

    def list(self) -> List[AttachmentInfo]:
        return [self.info.attachments[name] for name in sorted(self.info.attachments)]

    def names(self) -> List[str]:
        return sorted(self.info.attachments)

    def attachment_map(self) -> Dict[str, AttachmentInfo]:
        return dict(self.info.attachments)

    def read(self, name: str, *, verify: bool = True) -> bytes:
        return self._library.read_attachment(
            self.info.ticket, name, view=self.info.id, verify=verify
        )

    def open(self, name: str) -> BinaryIO:
        return self._library.open_attachment(
            self.info.ticket, name, view=self.info.id
        )

    def export(self, name: str, destination: Union[str, Path], *,
               verify: bool = True) -> ExportResult:
        return self._library.export_attachment(
            self.info.ticket, name, destination, view=self.info.id, verify=verify
        )

    def refresh(self) -> "ViewHandle":
        self.info = self._library.get_view(self.info.id)
        return self

    def release(self) -> ViewInfo:
        self.info = self._library.release_view(self.info.id)
        return self.info

    def restore(self) -> BatchResult:
        return self._library.restore_view(self.info.id)


@dataclass
class BatchResult:

    seq: int
    ticket: str
    kind: str  # "batch" | "restore"
    operations: int = 0
    put: List[str] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    restored_from: Optional[str] = None
    attachments: Dict[str, AttachmentInfo] = field(default_factory=dict)

    @property
    def commit_id(self) -> str:
        return f"B{self.seq:08d}"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "commit_id": self.commit_id,
            "ticket": self.ticket,
            "kind": self.kind,
            "operations": self.operations,
            "put": sorted(self.put),
            "removed": sorted(self.removed),
            "restored_from": self.restored_from,
            "attachments": [
                self.attachments[n].as_dict() for n in sorted(self.attachments)
            ],
        }


@dataclass
class ExportResult:
    """Result of streaming one original to a caller-chosen destination."""

    path: Path
    name: str
    size: int
    sha256: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            "path": str(self.path),
            "name": self.name,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass
class CompactReport:
    """Space reclaimed by one compaction run."""

    root: str
    removed_blobs: int = 0
    removed_blob_bytes: int = 0
    removed_temp_files: int = 0
    removed_temp_bytes: int = 0
    removed_index_temps: int = 0
    removed_index_temp_bytes: int = 0
    live_blobs: int = 0
    live_blob_bytes: int = 0
    blob_files_before: int = 0
    logical_bytes_before: int = 0
    logical_bytes_after: int = 0
    reclaimed_bytes: int = 0
    state_rewritten: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "root": self.root,
            "removed_blobs": self.removed_blobs,
            "removed_blob_bytes": self.removed_blob_bytes,
            "removed_temp_files": self.removed_temp_files,
            "removed_temp_bytes": self.removed_temp_bytes,
            "removed_index_temps": self.removed_index_temps,
            "removed_index_temp_bytes": self.removed_index_temp_bytes,
            "live_blobs": self.live_blobs,
            "live_blob_bytes": self.live_blob_bytes,
            "blob_files_before": self.blob_files_before,
            "logical_bytes_before": self.logical_bytes_before,
            "logical_bytes_after": self.logical_bytes_after,
            "reclaimed_bytes": self.reclaimed_bytes,
            "state_rewritten": self.state_rewritten,
        }


@dataclass
class LibraryStats:
    root: str
    seq: int
    tickets: int
    views_total: int
    views_active: int
    views_released: int
    blob_files: int
    blob_logical_bytes: int
    blob_live_bytes: int
    blob_dead_bytes: int
    meta_bytes: int
    tmp_bytes: int
    lock_bytes: int
    other_bytes: int
    total_logical_bytes: int
    live_blob_hashes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        data = self.__dict__.copy()
        data["root"] = str(self.root)
        return data


@dataclass
class VerifyReport:
    ok: bool
    checked: int
    errors: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "checked": self.checked, "errors": self.errors}

    def raise_if_bad(self) -> "VerifyReport":
        if not self.ok:
            raise ConsultCorruptError("; ".join(self.errors[:10]))
        return self


# ---------------------------------------------------------------------------
# Small filesystem / encoding helpers
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path: Union[str, Path], chunk: int = DEFAULT_CHUNK) -> Tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def fsync_directory(path: Union[str, Path]) -> None:
    """Durably persist directory entry changes (rename/unlink)."""
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        # Some filesystems (e.g. certain overlay/CI mounts) reject dir fsync;
        # the data files themselves were fsynced before the rename.
        pass
    finally:
        os.close(fd)


def _fault_point(name: str) -> None:
    """Test-only crash seam: ``MINIDUMP_CONSULT_FAULT_POINT=<name>`` SIGKILLs.

    The seam is inert unless the environment variable names a point reached
    by the running code.  It lets the recovery tests exercise a process dying
    in the middle of publication/compaction without a custom build.
    """
    if os.environ.get("MINIDUMP_CONSULT_FAULT_POINT") == name:
        try:
            sys_stderr = __import__("sys").stderr
            print(f"[consult] injected crash at {name}", file=sys_stderr, flush=True)
        except Exception:
            pass
        os.kill(os.getpid(), signal.SIGKILL)


@contextmanager
def exclusive_lock(root: Path, timeout: float = DEFAULT_LOCK_TIMEOUT):
    """Cross-process exclusive maintenance lock anchored at ``root/lock``.

    Readers deliberately do not take this lock: they rely on the atomic index
    swap and on immutable content-addressed blobs.  Only metadata commits and
    compaction serialize here, which also makes sweeping ``tmp/`` safe.
    """
    if fcntl is None:  # pragma: no cover - non-POSIX
        yield
        return

    root.mkdir(parents=True, exist_ok=True)
    lock_path = root / LOCK_FILENAME
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o644)
    deadline = time.monotonic() + max(0.0, float(timeout))
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ConsultLockTimeout(
                        f"等待会诊库维护锁超时（{timeout:.0f}s）: {lock_path}"
                    )
                time.sleep(0.02)
        try:
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        os.close(fd)


def _is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def iter_library_files(root: Path) -> Iterator[Tuple[Path, int]]:
    """Yield ``(path, logical_size)`` for every regular file under ``root``."""
    for dirpath, dirnames, filenames in os.walk(root):
        # Never descend into symlinked directories.
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for filename in filenames:
            path = Path(dirpath) / filename
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                yield path, int(st.st_size)


# ---------------------------------------------------------------------------
# Index (state.json) handling
# ---------------------------------------------------------------------------

def initial_state() -> Dict[str, Any]:
    ts = now_iso()
    return {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "seq": 0,
        "next_view": 1,
        "created_at": ts,
        "updated_at": ts,
        "last_compacted_at": None,
        "tickets": {},
        "views": {},
    }


def _state_paths(root: Path) -> Tuple[Path, Path]:
    meta = root / META_DIRNAME
    return meta / STATE_FILENAME, meta / STATE_BACKUP_FILENAME


def _read_state_file(path: Path) -> Optional[Dict[str, Any]]:
    try:
        raw = path.read_bytes()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("format") != FORMAT_NAME or data.get("version") != FORMAT_VERSION:
        return None
    if not isinstance(data.get("seq"), int) or isinstance(data.get("seq"), bool):
        return None
    if not isinstance(data.get("tickets"), dict) or not isinstance(data.get("views"), dict):
        return None
    return data


def load_state(root: Union[str, Path]) -> Dict[str, Any]:
    """Load the newest complete index, falling back to the backup/temps.

    This function is lock-free and safe to call from reader processes: the
    active index is only ever replaced by an atomic rename of a fully fsynced
    temp file.
    """
    root = Path(root)
    state_path, backup_path = _state_paths(root)
    data = _read_state_file(state_path)
    if data is not None:
        return data
    data = _read_state_file(backup_path)
    if data is not None:
        return data
    meta = root / META_DIRNAME
    if meta.is_dir():
        candidates = []
        for pattern in (".state.*.tmp", ".state.bak.*.tmp"):
            candidates.extend(meta.glob(pattern))
        candidates.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0.0)
        for candidate in reversed(candidates):
            data = _read_state_file(candidate)
            if data is not None:
                return data
    raise ConsultCorruptError(
        f"会诊库索引不可读且无可用备份: {state_path}（存储恢复后可删除残留临时文件再重试）"
    )


def _atomic_write_json(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        fsync_directory(path.parent)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def publish_state(root: Path, state: Dict[str, Any]) -> None:
    """Atomically publish ``state`` as the active index and refresh backup."""
    state["format"] = FORMAT_NAME
    state["version"] = FORMAT_VERSION
    state["updated_at"] = now_iso()
    payload = json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")

    state_path, backup_path = _state_paths(root)
    state_path.parent.mkdir(parents=True, exist_ok=True)

    tmp = state_path.with_name(
        f".state.{os.getpid()}.{uuid.uuid4().hex[:10]}.tmp"
    )
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        _fault_point("commit-state-tmp")
        os.replace(tmp, state_path)
        fsync_directory(state_path.parent)
        _fault_point("commit-state-replaced")
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise

    # Refresh the backup with the same complete payload (atomic as well).
    try:
        bak_tmp = backup_path.with_name(
            f".state.bak.{os.getpid()}.{uuid.uuid4().hex[:10]}.tmp"
        )
        fd = os.open(str(bak_tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(bak_tmp, backup_path)
        fsync_directory(backup_path.parent)
    except OSError:
        # The primary index is already durable; a stale backup only affects
        # disaster fallback and must not fail a confirmed commit.
        pass


# ---------------------------------------------------------------------------
# Operation coercion / validation
# ---------------------------------------------------------------------------

def _normalize_op_kind(kind: str) -> str:
    key = str(kind).strip().lower()
    if key in PUT_OP_ALIASES:
        return "put"
    if key in REMOVE_OP_ALIASES:
        return "remove"
    raise BatchValidationError(f"未知批次操作类型: {kind!r}（应为 put/register/replace 或 remove）")


def validate_attachment_name(name: Any) -> str:
    if not isinstance(name, str):
        raise BatchValidationError(f"附件名必须是字符串，收到: {name!r}")
    if not name:
        raise BatchValidationError("附件名不能为空")
    if len(name) > 255:
        raise BatchValidationError("附件名过长（最多 255 个字符）")
    if "/" in name or "\\" in name or "\x00" in name:
        raise BatchValidationError(f"附件名不能包含路径分隔符或 NUL: {name!r}")
    if name in (".", ".."):
        raise BatchValidationError(f"非法附件名: {name!r}")
    return name


def validate_ticket(ticket: Any) -> str:
    if ticket is None:
        raise BatchValidationError("必须指定工单号")
    if not isinstance(ticket, str) or not ticket.strip():
        raise BatchValidationError(f"工单号必须是非空字符串: {ticket!r}")
    return ticket.strip()


def coerce_op(raw: OpLike) -> Tuple[str, str, Optional[Source]]:
    """Normalize one user-supplied operation to ``(kind, name, source)``."""
    if isinstance(raw, Op):
        return raw.normalized_kind(), validate_attachment_name(raw.name), raw.source

    if isinstance(raw, Mapping):
        kind = raw.get("op", raw.get("action", raw.get("type", "put")))
        name = raw.get("name", raw.get("attachment", raw.get("filename", raw.get("file"))))
        source: Optional[Source] = None
        for key in ("source", "src", "path", "file_path", "filename_path", "input"):
            if key in raw and raw[key] is not None:
                source = raw[key]
                break
        if source is None:
            for key in ("data", "content", "bytes", "payload"):
                if key in raw and raw[key] is not None:
                    source = raw[key]
                    break
        return _normalize_op_kind(str(kind)), validate_attachment_name(name), source

    if isinstance(raw, (tuple, list)):
        seq = list(raw)
        if len(seq) == 3:
            kind, name, source = seq
            return _normalize_op_kind(str(kind)), validate_attachment_name(name), source
        if len(seq) == 2:
            first, second = seq
            first_s = str(first).strip().lower()
            if first_s in PUT_OP_ALIASES or first_s in REMOVE_OP_ALIASES:
                kind = _normalize_op_kind(first_s)
                if kind == "put":
                    return kind, validate_attachment_name(second), None
                return kind, validate_attachment_name(second), None
            # ("attachment-name", source) is a put shorthand.
            return "put", validate_attachment_name(first), second
        raise BatchValidationError(f"无法识别的批次操作（应为 2/3 元组）: {raw!r}")

    raise BatchValidationError(f"无法识别的批次操作: {raw!r}")


def coerce_view_id(view: Union[str, ViewInfo]) -> str:
    if isinstance(view, ViewInfo):
        return view.id
    return str(view)


def validate_view_id(view_id: str) -> str:
    vid = str(view_id)
    if not VIEW_ID_RE.match(vid):
        raise BatchValidationError(
            f"非法视图编号 {vid!r}；允许字母数字及 . _ -，长度 1..64"
        )
    return vid


# ---------------------------------------------------------------------------
# Content-addressed blob storage
# ---------------------------------------------------------------------------

def blob_path(root: Path, sha256_hex: str) -> Path:
    return root / BLOBS_DIRNAME / sha256_hex[:2] / sha256_hex


def _open_source(source: Source) -> Tuple[BinaryIO, bool]:
    """Return a binary readable handle and whether this helper opened it."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        return io.BytesIO(bytes(source)), True
    if hasattr(source, "read"):
        return source, False  # type: ignore[return-value]
    path = Path(os.fspath(source))
    if not path.is_file():
        raise BatchValidationError(f"附件源文件不存在或不是普通文件: {path}")
    return open(path, "rb"), True


def stage_blob(root: Union[str, Path], source: Source) -> BlobRef:
    """Stream ``source`` into ``tmp/``, hash it and publish to the blob store.

    The returned blob is durable (file + directory fsync) before this returns.
    The staging name is always removed; the final name is content-addressed.
    """
    root = Path(root)
    tmp_dir = root / TMP_DIRNAME
    tmp_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="stage-", suffix=".part", dir=str(tmp_dir))
    tmp = Path(tmp_name)
    handle: Optional[BinaryIO] = None
    source_handle: Optional[BinaryIO] = None
    opened_source = False
    try:
        os.fchmod(fd, 0o644)
        out = os.fdopen(fd, "wb")
        handle = out
        source_handle, opened_source = _open_source(source)
        digest = hashlib.sha256()
        size = 0
        while True:
            block = source_handle.read(DEFAULT_CHUNK)
            if not block:
                break
            if not isinstance(block, (bytes, bytearray, memoryview)):
                raise BatchValidationError("附件源必须以二进制模式提供字节")
            out.write(block)
            digest.update(block)
            size += len(block)
        out.flush()
        os.fsync(out.fileno())
        handle.close()
        handle = None
        sha = digest.hexdigest()

        shard_dir = root / BLOBS_DIRNAME / sha[:2]
        shard_dir.mkdir(parents=True, exist_ok=True)
        final = shard_dir / sha
        if final.exists():
            # Same content already published (possibly by a concurrent process).
            tmp.unlink()
        else:
            os.replace(tmp, final)
            fsync_directory(shard_dir)
            fsync_directory(root / BLOBS_DIRNAME)
        return BlobRef(sha256=sha, size=size)
    except BaseException:
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    finally:
        if opened_source and source_handle is not None:
            try:
                source_handle.close()
            except OSError:
                pass


def copy_blob_to(root: Path, ref: BlobRef, destination: Path,
                 verify: bool = True, name: Optional[str] = None) -> ExportResult:
    """Stream a blob to ``destination`` atomically and optionally verify it."""
    source = blob_path(root, ref.sha256)
    if not _is_regular_file(source):
        raise ConsultCorruptError(f"缺少 blob 原件: {source}")
    if destination.exists() and destination.is_dir():
        destination = destination / (name or _attachment_guess_name(ref))
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent)
    )
    tmp = Path(tmp_name)
    try:
        digest = hashlib.sha256()
        size = 0
        with open(source, "rb") as src, os.fdopen(fd, "wb") as out:
            while True:
                block = src.read(DEFAULT_CHUNK)
                if not block:
                    break
                out.write(block)
                digest.update(block)
                size += len(block)
            out.flush()
            os.fsync(out.fileno())
        actual_sha = digest.hexdigest()
        if verify and (actual_sha != ref.sha256 or size != ref.size):
            raise BlobIntegrityError(
                f"blob 校验失败: 记录 {ref.sha256}:{ref.size}，"
                f"实际 {actual_sha}:{size}"
            )
        os.replace(tmp, destination)
        fsync_directory(destination.parent)
        return ExportResult(path=destination, name=destination.name,
                            size=size, sha256=actual_sha)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _attachment_guess_name(ref: BlobRef) -> str:
    return ref.sha256 + ".dmp"


# ---------------------------------------------------------------------------
# Library handle
# ---------------------------------------------------------------------------

class ConsultLibrary:
    """Handle to one local consultation library directory.

    Instances are cheap: metadata is read from disk on every operation so that
    a long-lived handle in one process always observes commits made by other
    processes.  Use :func:`open_library` or ``ConsultLibrary(path)``.
    """

    def __init__(self, root: Union[str, Path], *, create: bool = True,
                 default_ticket: Optional[str] = None,
                 lock_timeout: float = DEFAULT_LOCK_TIMEOUT):
        self.root = Path(os.path.abspath(os.fspath(root)))
        self.default_ticket = (
            validate_ticket(default_ticket) if default_ticket is not None else None
        )
        self.lock_timeout = float(lock_timeout)
        self._initialize(create=create)

    # -- lifecycle ---------------------------------------------------------

    @classmethod
    def open(cls, root: Union[str, Path], *, create: bool = True,
             **kwargs: Any) -> "ConsultLibrary":
        return cls(root, create=create, **kwargs)

    def __enter__(self) -> "ConsultLibrary":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """No persistent resources are held; provided for API symmetry."""
        return None

    def _initialize(self, *, create: bool) -> None:
        root = self.root
        if root.exists() or root.is_symlink():
            if not root.is_dir():
                raise LibraryNotFound(root) if not create else ConsultError(
                    f"会诊库路径已存在且不是目录: {root}"
                )
        elif not create:
            raise LibraryNotFound(root)
        else:
            root.mkdir(parents=True, exist_ok=True)

        (root / BLOBS_DIRNAME).mkdir(parents=True, exist_ok=True)
        (root / TMP_DIRNAME).mkdir(parents=True, exist_ok=True)
        (root / META_DIRNAME).mkdir(parents=True, exist_ok=True)
        try:
            (root / LOCK_FILENAME).touch(exist_ok=True)
        except OSError:
            pass

        with exclusive_lock(root, timeout=self.lock_timeout):
            state_path, backup_path = _state_paths(root)
            if not state_path.exists() and not backup_path.exists():
                publish_state(root, initial_state())
            else:
                # Validate that the on-disk index is recoverable.
                load_state(root)

    def _lock(self, timeout: Optional[float] = None):
        return exclusive_lock(self.root, self.lock_timeout if timeout is None else timeout)

    def _resolve_ticket(self, ticket: Optional[str], state: Mapping[str, Any]) -> str:
        if ticket is not None:
            return validate_ticket(ticket)
        if self.default_ticket is not None:
            return self.default_ticket
        tickets = list(state.get("tickets", {}))
        if len(tickets) == 1:
            return tickets[0]
        if not tickets:
            raise TicketNotFound(None)
        raise BatchValidationError("库中有多个工单，请显式指定工单号")

    # -- writing: atomic batches ------------------------------------------

    def batch(self, ticket: Optional[str] = None) -> "BatchBuilder":
        """Return a fluent builder for one atomic multi-op batch."""
        return BatchBuilder(self, ticket)

    def commit_batch(self, ticket: Optional[str], operations: Sequence[OpLike],
                    *, lock_timeout: Optional[float] = None) -> BatchResult:
        """Commit one atomic batch for ``ticket``.

        ``operations`` is any iterable of :class:`Op`, tuples or mappings.
        Every put source is streamed into the content-addressed store before
        the single index swap; a validation or I/O failure leaves the previous
        complete state visible.
        """
        if operations is None:
            raise BatchValidationError("批次操作列表不能为空")
        raw_ops = list(operations)
        if not raw_ops:
            raise BatchValidationError("批次至少需要一个操作")
        parsed = [coerce_op(op) for op in raw_ops]

        with self._lock(lock_timeout):
            state = load_state(self.root)
            target = self._resolve_ticket(ticket, state)
            tickets = state.setdefault("tickets", {})
            tstate = tickets.get(target)
            current: Dict[str, Any] = dict(tstate["attachments"]) if tstate else {}

            # Fold the batch onto the current map.  Last put per name wins;
            # remove/put ordering within the batch is honored.
            pending_puts: Dict[str, Source] = {}
            batch_removed = set()
            ever_put = set()
            for kind, name, source in parsed:
                validate_attachment_name(name)
                if kind == "put":
                    if source is None:
                        raise BatchValidationError(f"put 操作缺少源内容: {name!r}")
                    pending_puts[name] = source
                    ever_put.add(name)
                    batch_removed.discard(name)
                else:
                    pending_puts.pop(name, None)
                    if name not in current and name not in ever_put:
                        raise AttachmentNotFound(target, name)
                    batch_removed.add(name)

            # Stage every winning put exactly once, durably, before publishing.
            put_refs: Dict[str, BlobRef] = {}
            for name, source in pending_puts.items():
                put_refs[name] = stage_blob(self.root, source)
            _fault_point("commit-stage-done")

            new_map: Dict[str, Any] = {}
            for name, ref in current.items():
                if name not in batch_removed:
                    new_map[name] = dict(ref)
            for name, ref in put_refs.items():
                new_map[name] = ref.as_dict()

            seq = int(state.get("seq", 0)) + 1
            prev_rev = int(tstate["rev"]) if tstate else 0
            tickets[target] = {
                "rev": prev_rev + 1,
                "head_seq": seq,
                "attachments": new_map,
                "last_restore": (tstate or {}).get("last_restore"),
            }
            state["seq"] = seq
            publish_state(self.root, state)

            final_info = {
                name: AttachmentInfo(name=name, size=ref["size"], sha256=ref["sha256"])
                for name, ref in sorted(new_map.items())
            }
            removed_names = sorted(set(current) - set(new_map))
            return BatchResult(
                seq=seq,
                ticket=target,
                kind="batch",
                operations=len(parsed),
                put=sorted(pending_puts),
                removed=removed_names,
                attachments=final_info,
            )

    # Convenience single-attachment wrappers (each is still one batch).
    def register(self, ticket: Optional[str], name: str, source: Source,
                 **kwargs: Any) -> BatchResult:
        """Register a new attachment (alias of a one-op ``put`` batch)."""
        return self.commit_batch(ticket, [Put(name, source)], **kwargs)

    def put_attachment(self, ticket: Optional[str], name: str, source: Source,
                       **kwargs: Any) -> BatchResult:
        """Register or replace one attachment in a one-op atomic batch."""
        return self.commit_batch(ticket, [Put(name, source)], **kwargs)

    def replace_attachment(self, ticket: Optional[str], name: str, source: Source,
                           **kwargs: Any) -> BatchResult:
        """Replace one attachment's bytes in a one-op atomic batch."""
        return self.commit_batch(ticket, [Put(name, source)], **kwargs)

    def remove_attachment(self, ticket: Optional[str], name: str,
                          **kwargs: Any) -> BatchResult:
        """撤下 one attachment in a one-op atomic batch."""
        return self.commit_batch(ticket, [Remove(name)], **kwargs)

    # Additional vocabulary aliases for the write surface (methods defined
    # above this point).  Read/view aliases are attached at the end of the
    # class after every method has been defined.
    add_attachment = register
    upload_attachment = register
    store_attachment = register
    add_file = register
    register_file = register
    put_file = put_attachment
    replace_file = replace_attachment
    delete_attachment = remove_attachment
    unregister_attachment = remove_attachment
    drop_attachment = remove_attachment

    # -- views: retain / inspect / release / restore -----------------------

    def save_view(self, ticket: Optional[str] = None, *,
                  view_id: Optional[str] = None,
                  lock_timeout: Optional[float] = None) -> ViewInfo:
        """Pin the ticket's current complete state as a numbered view."""
        with self._lock(lock_timeout):
            state = load_state(self.root)
            target = self._resolve_ticket(ticket, state)
            tstate = state.get("tickets", {}).get(target)
            if tstate is None:
                raise TicketNotFound(target)

            if view_id is None:
                vid = f"{AUTO_VIEW_PREFIX}{int(state.get('next_view', 1)):06d}"
                state["next_view"] = int(state.get("next_view", 1)) + 1
            else:
                vid = validate_view_id(view_id)
                if vid in state.get("views", {}):
                    raise ViewIdExists(f"视图编号已存在: {vid}")

            record = {
                "id": vid,
                "ticket": target,
                "seq": int(tstate.get("head_seq", 0)),
                "created_at": now_iso(),
                "released": False,
                "released_at": None,
                "attachments": {
                    name: dict(ref) for name, ref in tstate["attachments"].items()
                },
            }
            state.setdefault("views", {})[vid] = record
            state["seq"] = int(state.get("seq", 0)) + 1
            publish_state(self.root, state)
            return ViewInfo.from_record(vid, record)

    def retain_view(self, ticket: Optional[str] = None, **kwargs: Any) -> ViewInfo:
        return self.save_view(ticket, **kwargs)

    def create_view(self, ticket: Optional[str] = None, **kwargs: Any) -> ViewInfo:
        return self.save_view(ticket, **kwargs)

    def get_view(self, view: Union[str, ViewInfo], *,
                 include_released: bool = False) -> ViewInfo:
        vid = coerce_view_id(view)
        state = load_state(self.root)
        rec = state.get("views", {}).get(vid)
        if rec is None:
            raise ViewNotFound(vid)
        info = ViewInfo.from_record(vid, rec)
        if info.released and not include_released:
            raise ViewReleased(vid)
        return info

    def open_view(self, view: Union[str, ViewInfo], *,
                  include_released: bool = False) -> ViewHandle:
        """Return a bound :class:`ViewHandle` for a retained view number."""
        return ViewHandle(self, self.get_view(view, include_released=include_released))

    def list_views(self, ticket: Optional[str] = None, *,
                   include_released: bool = False) -> List[ViewInfo]:
        state = load_state(self.root)
        target = None
        if ticket is not None:
            target = validate_ticket(ticket)
        result = []
        for vid, rec in state.get("views", {}).items():
            if target is not None and str(rec.get("ticket")) != target:
                continue
            info = ViewInfo.from_record(vid, rec)
            if info.released and not include_released:
                continue
            result.append(info)
        return sorted(result, key=lambda v: v.id)

    def views(self, ticket: Optional[str] = None, *,
             include_released: bool = False) -> List[ViewInfo]:
        return self.list_views(ticket, include_released=include_released)

    def release_view(self, view: Union[str, ViewInfo], *,
                      lock_timeout: Optional[float] = None) -> ViewInfo:
        """Mark a retained view released.  Idempotent."""
        vid = coerce_view_id(view)
        with self._lock(lock_timeout):
            state = load_state(self.root)
            rec = state.get("views", {}).get(vid)
            if rec is None:
                raise ViewNotFound(vid)
            if not rec.get("released"):
                rec["released"] = True
                rec["released_at"] = now_iso()
                state["seq"] = int(state.get("seq", 0)) + 1
                publish_state(self.root, state)
            return ViewInfo.from_record(vid, rec)

    def delete_view(self, view: Union[str, ViewInfo], **kwargs: Any) -> ViewInfo:
        return self.release_view(view, **kwargs)

    def drop_view(self, view: Union[str, ViewInfo], **kwargs: Any) -> ViewInfo:
        return self.release_view(view, **kwargs)

    def restore_view(self, view: Union[str, ViewInfo], *,
                      ticket: Optional[str] = None,
                      lock_timeout: Optional[float] = None) -> BatchResult:
        """Restore a retained view's complete map as the ticket's current state."""
        vid = coerce_view_id(view)
        with self._lock(lock_timeout):
            state = load_state(self.root)
            rec = state.get("views", {}).get(vid)
            if rec is None:
                raise ViewNotFound(vid)
            if rec.get("released"):
                raise ViewReleased(vid)
            source_ticket = str(rec["ticket"])
            target = source_ticket if ticket is None else validate_ticket(ticket)
            if ticket is not None and target != source_ticket:
                raise BatchValidationError(
                    f"视图 {vid} 属于工单 {source_ticket!r}，不能恢复到工单 {target!r}"
                )

            tickets = state.setdefault("tickets", {})
            tstate = tickets.get(target)
            new_map = {name: dict(ref) for name, ref in (rec.get("attachments") or {}).items()}
            seq = int(state.get("seq", 0)) + 1
            tickets[target] = {
                "rev": (int(tstate["rev"]) if tstate else 0) + 1,
                "head_seq": seq,
                "attachments": new_map,
                "last_restore": {"from_view": vid, "at": now_iso()},
            }
            state["seq"] = seq
            publish_state(self.root, state)

            final_info = {
                name: AttachmentInfo(name=name, size=ref["size"], sha256=ref["sha256"])
                for name, ref in sorted(new_map.items())
            }
            old_map = dict(tstate["attachments"]) if tstate else {}
            return BatchResult(
                seq=seq,
                ticket=target,
                kind="restore",
                operations=1,
                put=sorted(new_map.keys() - set(old_map)),
                removed=sorted(set(old_map) - set(new_map)),
                restored_from=vid,
                attachments=final_info,
            )

    def restore_snapshot(self, view: Union[str, ViewInfo], **kwargs: Any) -> BatchResult:
        return self.restore_view(view, **kwargs)

    # -- reading -----------------------------------------------------------

    def tickets(self) -> List[str]:
        state = load_state(self.root)
        return sorted(state.get("tickets", {}).keys())

    def _snapshot_map(self, ticket: Optional[str],
                      view: Optional[Union[str, ViewInfo]]) -> Tuple[str, Dict[str, AttachmentInfo]]:
        state = load_state(self.root)
        if view is not None:
            vid = coerce_view_id(view)
            rec = state.get("views", {}).get(vid)
            if rec is None:
                raise ViewNotFound(vid)
            if rec.get("released"):
                raise ViewReleased(vid)
            vticket = str(rec["ticket"])
            if ticket is not None and validate_ticket(ticket) != vticket:
                raise BatchValidationError(
                    f"视图 {vid} 属于工单 {vticket!r}，与指定工单 {ticket!r} 不一致"
                )
            info = ViewInfo.from_record(vid, rec)
            return vticket, dict(info.attachments)

        target = self._resolve_ticket(ticket, state)
        tstate = state.get("tickets", {}).get(target)
        if tstate is None:
            raise TicketNotFound(target)
        attachments = {
            name: AttachmentInfo(name=name, size=int(ref["size"]), sha256=str(ref["sha256"]))
            for name, ref in tstate["attachments"].items()
        }
        return target, attachments

    def list_attachments(self, ticket: Optional[str] = None, *,
                         view: Optional[Union[str, ViewInfo]] = None
                         ) -> List[AttachmentInfo]:
        """List the attachments of the current ticket view or a retained view."""
        _ticket, attachments = self._snapshot_map(ticket, view)
        return [attachments[name] for name in sorted(attachments)]

    def list_files(self, ticket: Optional[str] = None, *,
                   view: Optional[Union[str, ViewInfo]] = None) -> List[AttachmentInfo]:
        return self.list_attachments(ticket, view=view)

    def attachment_map(self, ticket: Optional[str] = None, *,
                       view: Optional[Union[str, ViewInfo]] = None
                       ) -> Dict[str, AttachmentInfo]:
        _ticket, attachments = self._snapshot_map(ticket, view)
        return attachments

    def get_attachment_info(self, ticket: Optional[str], name: str, *,
                            view: Optional[Union[str, ViewInfo]] = None) -> AttachmentInfo:
        name = validate_attachment_name(name)
        _ticket, attachments = self._snapshot_map(ticket, view)
        try:
            return attachments[name]
        except KeyError:
            raise AttachmentNotFound(_ticket, name, coerce_view_id(view) if view else None)

    def open_attachment(self, ticket: Optional[str], name: str, *,
                         view: Optional[Union[str, ViewInfo]] = None) -> BinaryIO:
        """Open the original bytes as a binary file-like stream.

        The returned handle points at the immutable content-addressed blob;
        keep it open across a compaction -- live blobs are never deleted.
        """
        info = self.get_attachment_info(ticket, name, view=view)
        path = blob_path(self.root, info.sha256)
        if not _is_regular_file(path):
            raise ConsultCorruptError(f"缺少附件原件: {name} ({info.sha256}) -> {path}")
        return open(path, "rb")

    def read_attachment(self, ticket: Optional[str], name: str, *,
                        view: Optional[Union[str, ViewInfo]] = None,
                        verify: bool = True) -> bytes:
        """Return the complete original bytes, verifying SHA-256 by default."""
        info = self.get_attachment_info(ticket, name, view=view)
        with self.open_attachment(ticket, name, view=view) as handle:
            data = handle.read()
        if verify:
            actual = hashlib.sha256(data).hexdigest()
            if actual != info.sha256 or len(data) != info.size:
                raise BlobIntegrityError(
                    f"附件 {name!r} 校验失败: 记录 {info.sha256}:{info.size}，"
                    f"实际 {actual}:{len(data)}"
                )
        return data

    def get_attachment(self, ticket: Optional[str], name: str, *,
                        view: Optional[Union[str, ViewInfo]] = None,
                        verify: bool = True) -> bytes:
        return self.read_attachment(ticket, name, view=view, verify=verify)

    def read_file(self, ticket: Optional[str], name: str, *,
                  view: Optional[Union[str, ViewInfo]] = None) -> bytes:
        return self.read_attachment(ticket, name, view=view)

    def export_attachment(self, ticket: Optional[str], name: str,
                          destination: Union[str, Path], *,
                          view: Optional[Union[str, ViewInfo]] = None,
                          verify: bool = True) -> ExportResult:
        """Copy the original byte-for-byte to ``destination`` (outside the lib)."""
        info = self.get_attachment_info(ticket, name, view=view)
        dest = Path(os.fspath(destination))
        ref = BlobRef(sha256=info.sha256, size=info.size)
        return copy_blob_to(self.root, ref, dest, verify=verify, name=info.name)

    def fetch_attachment(self, ticket: Optional[str], name: str,
                        destination: Optional[Union[str, Path]] = None, *,
                        view: Optional[Union[str, ViewInfo]] = None,
                        verify: bool = True) -> Union[bytes, ExportResult]:
        """With ``destination`` None return bytes; otherwise export to path."""
        if destination is None:
            return self.read_attachment(ticket, name, view=view, verify=verify)
        return self.export_attachment(
            ticket, name, destination, view=view, verify=verify
        )

    def fetch(self, ticket: Optional[str], name: str,
              destination: Optional[Union[str, Path]] = None, *,
              view: Optional[Union[str, ViewInfo]] = None) -> Union[bytes, ExportResult]:
        return self.fetch_attachment(ticket, name, destination, view=view)

    # -- inspection / maintenance ------------------------------------------

    def live_blob_hashes(self, state: Optional[Mapping[str, Any]] = None) -> Dict[str, int]:
        """All blob hashes reachable from current tickets and active views."""
        if state is None:
            state = load_state(self.root)
        live: Dict[str, int] = {}
        for ticket_state in state.get("tickets", {}).values():
            for ref in ticket_state.get("attachments", {}).values():
                blob = BlobRef.from_dict(ref)
                live[blob.sha256] = blob.size
        for rec in state.get("views", {}).values():
            if rec.get("released"):
                continue
            for ref in rec.get("attachments", {}).values():
                blob = BlobRef.from_dict(ref)
                live[blob.sha256] = blob.size
        return live

    def logical_size(self) -> int:
        return sum(size for _path, size in iter_library_files(self.root))

    def stats(self) -> LibraryStats:
        state = load_state(self.root)
        live = self.live_blob_hashes(state)

        blob_files = 0
        blob_bytes = 0
        meta_bytes = 0
        tmp_bytes = 0
        lock_bytes = 0
        other_bytes = 0
        for path, size in iter_library_files(self.root):
            rel = path.relative_to(self.root)
            top = rel.parts[0] if rel.parts else ""
            if top == BLOBS_DIRNAME:
                blob_files += 1
                blob_bytes += size
            elif top == META_DIRNAME:
                meta_bytes += size
            elif top == TMP_DIRNAME:
                tmp_bytes += size
            elif str(rel) == LOCK_FILENAME:
                lock_bytes += size
            else:
                other_bytes += size

        live_bytes = sum(live.values())
        active_views = sum(1 for v in state.get("views", {}).values() if not v.get("released"))
        released_views = len(state.get("views", {})) - active_views
        return LibraryStats(
            root=str(self.root),
            seq=int(state.get("seq", 0)),
            tickets=len(state.get("tickets", {})),
            views_total=len(state.get("views", {})),
            views_active=active_views,
            views_released=released_views,
            blob_files=blob_files,
            blob_logical_bytes=blob_bytes,
            blob_live_bytes=live_bytes,
            blob_dead_bytes=max(0, blob_bytes - live_bytes),
            meta_bytes=meta_bytes,
            tmp_bytes=tmp_bytes,
            lock_bytes=lock_bytes,
            other_bytes=other_bytes,
            total_logical_bytes=blob_bytes + meta_bytes + tmp_bytes + lock_bytes + other_bytes,
            live_blob_hashes=sorted(live),
        )

    def verify(self) -> VerifyReport:
        """Check every reachable blob exists with matching size and SHA-256."""
        state = load_state(self.root)
        live = self.live_blob_hashes(state)
        errors: List[str] = []
        checked = 0
        for sha, size in sorted(live.items()):
            path = blob_path(self.root, sha)
            if not _is_regular_file(path):
                errors.append(f"缺少 blob {sha}")
                continue
            try:
                actual_sha, actual_size = hash_file(path)
            except OSError as exc:
                errors.append(f"无法读取 blob {sha}: {exc}")
                continue
            checked += 1
            if actual_size != size:
                errors.append(f"blob {sha} 大小不符: 记录 {size} 实际 {actual_size}")
            if actual_sha != sha:
                errors.append(f"blob {sha} SHA-256 不符: 实际 {actual_sha}")
        # Every blob file on disk should at least be parseable/named correctly.
        blob_dir = self.root / BLOBS_DIRNAME
        if blob_dir.is_dir():
            for shard in blob_dir.iterdir():
                if not shard.is_dir() or not re.fullmatch(r"[0-9a-f]{2}", shard.name):
                    continue
                for path in shard.iterdir():
                    if not _is_regular_file(path):
                        continue
                    if not re.fullmatch(r"[0-9a-f]{64}", path.name):
                        errors.append(f"blob 文件名非法: {path}")
        return VerifyReport(ok=not errors, checked=checked, errors=errors)

    def compact(self, *, rewrite_state: bool = True,
                lock_timeout: Optional[float] = None) -> CompactReport:
        """Reclaim unreachable originals and sweep leftover temp/index files.

        Safe to run while independent readers use active views: only blobs not
        referenced by any current ticket or active view are unlinked, and the
        metadata index is swapped atomically.  The operation is idempotent
        and crash-safe; a killed run simply leaves some garbage for the next
        run.
        """
        before = self.logical_size()
        with self._lock(lock_timeout):
            state = load_state(self.root)
            live = self.live_blob_hashes(state)
            live_bytes = sum(live.values())

            report = CompactReport(
                root=str(self.root),
                live_blobs=len(live),
                live_blob_bytes=live_bytes,
                logical_bytes_before=before,
            )

            # 1) Remove unreferenced content blobs.
            blob_dir = self.root / BLOBS_DIRNAME
            if blob_dir.is_dir():
                for shard in sorted(blob_dir.iterdir()):
                    if not shard.is_dir():
                        continue
                    for path in sorted(shard.iterdir()):
                        if not _is_regular_file(path):
                            continue
                        report.blob_files_before += 1
                        if path.name not in live:
                            try:
                                report.removed_blob_bytes += path.stat().st_size
                            except OSError:
                                report.removed_blob_bytes += 0
                            try:
                                path.unlink()
                                report.removed_blobs += 1
                            except OSError:
                                pass
                    try:
                        shard.rmdir()  # only removes empty shard dirs
                    except OSError:
                        pass
                fsync_directory(blob_dir)
            _fault_point("compact-after-delete")

            # 2) Sweep staging copies left by crashed/finished publishers.
            #    The maintenance lock excludes any in-flight commit because
            #    staging happens inside the same lock.
            tmp_dir = self.root / TMP_DIRNAME
            if tmp_dir.is_dir():
                for path in list(tmp_dir.rglob("*")):
                    if _is_regular_file(path):
                        try:
                            report.removed_temp_bytes += path.stat().st_size
                        except OSError:
                            pass
                        try:
                            path.unlink()
                            report.removed_temp_files += 1
                        except OSError:
                            pass
                for dirpath, dirnames, filenames in os.walk(tmp_dir, topdown=False):
                    for name in filenames:
                        try:
                            (Path(dirpath) / name).unlink()
                        except OSError:
                            pass
                    try:
                        os.rmdir(dirpath)
                    except OSError:
                        pass
                tmp_dir.mkdir(parents=True, exist_ok=True)
                fsync_directory(tmp_dir)

            # 3) Sweep stale atomic-index temp files (never the active/bak).
            meta_dir = self.root / META_DIRNAME
            if meta_dir.is_dir():
                for path in list(meta_dir.iterdir()):
                    if not _is_regular_file(path):
                        continue
                    name = path.name
                    is_index_tmp = (
                        name.endswith(".tmp")
                        or name.startswith(".state.")
                        or name.startswith(f".{STATE_FILENAME}.")
                        or name.startswith(f".{STATE_BACKUP_FILENAME}.")
                    )
                    if is_index_tmp and name not in (STATE_FILENAME, STATE_BACKUP_FILENAME):
                        try:
                            report.removed_index_temp_bytes += path.stat().st_size
                        except OSError:
                            pass
                        try:
                            path.unlink()
                            report.removed_index_temps += 1
                        except OSError:
                            pass
                fsync_directory(meta_dir)

            # 4) Normalize/persist the index with a compaction marker.
            if rewrite_state:
                state["last_compacted_at"] = now_iso()
                publish_state(self.root, state)
                report.state_rewritten = True
                _fault_point("compact-state-replaced")

            fsync_directory(self.root)

        after = self.logical_size()
        report.logical_bytes_after = after
        report.reclaimed_bytes = max(0, before - after)
        return report

    # Common aliases for the space-reclamation operation.
    gc = compact
    garbage_collect = compact
    vacuum = compact
    organize = compact
    reclaim = compact
    cleanup = compact

    # Read/view vocabulary aliases (all target methods are defined above).
    get_file = read_attachment
    read_file_bytes = read_attachment
    download_bytes = read_attachment
    export_file = export_attachment
    download = export_attachment
    save_snapshot = save_view
    pin_view = save_view
    new_view = save_view
    snapshot_view = save_view
    open_snapshot = open_view


class BatchBuilder:
    """Fluent batch builder::

        lib.batch("T-1").put("a.dmp", path).remove("old.dmp").commit()
    """

    def __init__(self, library: ConsultLibrary, ticket: Optional[str]):
        self._lib = library
        self._ticket = ticket
        self._ops: List[Op] = []

    def put(self, name: str, source: Source) -> "BatchBuilder":
        self._ops.append(Put(name, source))
        return self

    def register(self, name: str, source: Source) -> "BatchBuilder":
        return self.put(name, source)

    def replace(self, name: str, source: Source) -> "BatchBuilder":
        return self.put(name, source)

    def add(self, name: str, source: Source) -> "BatchBuilder":
        return self.put(name, source)

    def remove(self, name: str) -> "BatchBuilder":
        self._ops.append(Remove(name))
        return self

    def commit(self, *, lock_timeout: Optional[float] = None) -> BatchResult:
        return self._lib.commit_batch(self._ticket, self._ops, lock_timeout=lock_timeout)


# Convenience alias matching the task vocabulary.
ConsultStore = ConsultLibrary
ConsultationLibrary = ConsultLibrary
ConsultLib = ConsultLibrary


# ---------------------------------------------------------------------------
# Module-level functional API (open a handle per call; process-safe)
# ---------------------------------------------------------------------------

def open_library(root: Union[str, Path], *, create: bool = True,
                 default_ticket: Optional[str] = None,
                 lock_timeout: float = DEFAULT_LOCK_TIMEOUT) -> ConsultLibrary:
    """Open (or create) the consultation library at ``root``."""
    return ConsultLibrary(
        root, create=create, default_ticket=default_ticket,
        lock_timeout=lock_timeout,
    )


def commit_batch(root: Union[str, Path], ticket: Optional[str],
                 operations: Sequence[OpLike], **kwargs: Any) -> BatchResult:
    with ConsultLibrary(root) as lib:
        return lib.commit_batch(ticket, operations, **kwargs)


def register_attachment(root: Union[str, Path], ticket: Optional[str],
                         name: str, source: Source, **kwargs: Any) -> BatchResult:
    with ConsultLibrary(root) as lib:
        return lib.register(ticket, name, source, **kwargs)


def remove_attachment(root: Union[str, Path], ticket: Optional[str],
                      name: str, **kwargs: Any) -> BatchResult:
    with ConsultLibrary(root) as lib:
        return lib.remove_attachment(ticket, name, **kwargs)


def list_tickets(root: Union[str, Path]) -> List[str]:
    with ConsultLibrary(root) as lib:
        return lib.tickets()


def list_attachments(root: Union[str, Path], ticket: Optional[str] = None, *,
                      view: Optional[Union[str, ViewInfo]] = None
                      ) -> List[AttachmentInfo]:
    with ConsultLibrary(root) as lib:
        return lib.list_attachments(ticket, view=view)


def get_attachment(root: Union[str, Path], ticket: Optional[str], name: str, *,
                    view: Optional[Union[str, ViewInfo]] = None,
                    verify: bool = True) -> bytes:
    with ConsultLibrary(root) as lib:
        return lib.read_attachment(ticket, name, view=view, verify=verify)


def fetch_attachment(root: Union[str, Path], ticket: Optional[str], name: str,
                     destination: Optional[Union[str, Path]] = None, *,
                     view: Optional[Union[str, ViewInfo]] = None,
                     verify: bool = True) -> Union[bytes, ExportResult]:
    with ConsultLibrary(root) as lib:
        return lib.fetch_attachment(
            ticket, name, destination, view=view, verify=verify
        )


def save_view(root: Union[str, Path], ticket: Optional[str] = None, *,
              view_id: Optional[str] = None, **kwargs: Any) -> ViewInfo:
    with ConsultLibrary(root) as lib:
        return lib.save_view(ticket, view_id=view_id, **kwargs)


def get_view(root: Union[str, Path], view_id: str, *,
             include_released: bool = False) -> ViewInfo:
    with ConsultLibrary(root) as lib:
        return lib.get_view(view_id, include_released=include_released)


def open_view(root: Union[str, Path], view_id: str, *,
               include_released: bool = False) -> ViewHandle:
    """Open a bound :class:`ViewHandle` for a retained view number."""
    with ConsultLibrary(root) as lib:
        return lib.open_view(view_id, include_released=include_released)


def list_views(root: Union[str, Path], ticket: Optional[str] = None, *,
               include_released: bool = False) -> List[ViewInfo]:
    with ConsultLibrary(root) as lib:
        return lib.list_views(ticket, include_released=include_released)


def release_view(root: Union[str, Path], view_id: str, **kwargs: Any) -> ViewInfo:
    with ConsultLibrary(root) as lib:
        return lib.release_view(view_id, **kwargs)


def restore_view(root: Union[str, Path], view_id: str, *,
                 ticket: Optional[str] = None, **kwargs: Any) -> BatchResult:
    with ConsultLibrary(root) as lib:
        return lib.restore_view(view_id, ticket=ticket, **kwargs)


def compact_library(root: Union[str, Path], **kwargs: Any) -> CompactReport:
    with ConsultLibrary(root) as lib:
        return lib.compact(**kwargs)


def library_stats(root: Union[str, Path]) -> LibraryStats:
    with ConsultLibrary(root) as lib:
        return lib.stats()


def verify_library(root: Union[str, Path]) -> VerifyReport:
    with ConsultLibrary(root) as lib:
        return lib.verify()


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------

def _build_parser() -> "argparse.ArgumentParser":
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m minidump.consult",
        description="本机会诊库：按工单号与附件名原子登记/替换/撤下 Minidump 批次，"
                    "保存可跨进程重启的完整视图编号，并整理回收空间。",
    )
    parser.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="创建/打开一个会诊库目录")
    p_init.add_argument("root")

    p_put = sub.add_parser("put", help="单个附件的登记/替换（一个原子批次）")
    p_put.add_argument("root")
    p_put.add_argument("ticket")
    p_put.add_argument("name")
    p_put.add_argument("source", help="本地原件路径")

    p_rm = sub.add_parser("remove", help="撤下一个附件（一个原子批次）")
    p_rm.add_argument("root")
    p_rm.add_argument("ticket")
    p_rm.add_argument("name")

    p_commit = sub.add_parser("commit", help="按清单提交一个任意多操作的原子批次")
    p_commit.add_argument("root")
    p_commit.add_argument("ticket")
    p_commit.add_argument(
        "manifest",
        help="JSON 清单：操作列表，或 {'ops': [...]}；每个操作为 "
             "{'op':'put','name':'a.dmp','path':'/src/a.dmp'} 或 "
             "{'op':'remove','name':'old.dmp'}",
    )

    p_list = sub.add_parser("list", help="列出当前视图或指定保留视图的附件")
    p_list.add_argument("root")
    p_list.add_argument("ticket", nargs="?", default=None)
    p_list.add_argument("--view", dest="view_id", default=None)

    p_fetch = sub.add_parser("fetch", help="按名称逐字节取回原件到目标路径")
    p_fetch.add_argument("root")
    p_fetch.add_argument("ticket", nargs="?", default=None)
    p_fetch.add_argument("name")
    p_fetch.add_argument("destination")
    p_fetch.add_argument("--view", dest="view_id", default=None)

    p_save = sub.add_parser("save-view", help="把当前完整视图保存为编号")
    p_save.add_argument("root")
    p_save.add_argument("ticket", nargs="?", default=None)
    p_save.add_argument("--view-id", default=None)

    p_views = sub.add_parser("views", help="列出保留视图编号")
    p_views.add_argument("root")
    p_views.add_argument("ticket", nargs="?", default=None)
    p_views.add_argument("--all", action="store_true", help="包含已释放编号")

    p_rel = sub.add_parser("release-view", help="释放一个视图编号")
    p_rel.add_argument("root")
    p_rel.add_argument("view_id")

    p_restore = sub.add_parser("restore", help="把保留视图整体恢复为当前目录")
    p_restore.add_argument("root")
    p_restore.add_argument("view_id")
    p_restore.add_argument("--ticket", default=None)

    p_compact = sub.add_parser("compact", help="整理：删除无引用原件与临时文件")
    p_compact.add_argument("root")

    p_stats = sub.add_parser("stats", help="输出库的空间与视图统计")
    p_stats.add_argument("root")

    p_verify = sub.add_parser("verify", help="校验所有可达 blob 的大小与 SHA-256")
    p_verify.add_argument("root")

    for sp in (p_init, p_put, p_rm, p_commit, p_list, p_fetch, p_save, p_views,
               p_rel, p_restore, p_compact, p_stats, p_verify):
        sp.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="以 JSON 输出结果")
    return parser


def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, default=str))


def _load_manifest(path_text: str) -> List[Any]:
    if path_text == "-":
        import sys
        raw = sys.stdin.read()
    else:
        raw = Path(path_text).read_text(encoding="utf-8")
    data = json.loads(raw)
    if isinstance(data, Mapping) and "ops" in data:
        data = data["ops"]
    if not isinstance(data, list):
        raise BatchValidationError("批次清单必须是操作列表或包含 ops 的对象")
    return data


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Command-line entry point; returns a process exit code."""
    import argparse
    import sys

    parser = _build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))

    try:
        if args.command == "init":
            lib = ConsultLibrary(args.root)
            stats = lib.stats()
            if as_json:
                _emit_json({"root": str(lib.root), "initialized": True,
                            "total_logical_bytes": stats.total_logical_bytes})
            else:
                print(f"会诊库已就绪: {lib.root}")
            return 0

        if args.command == "put":
            result = commit_batch(
                args.root, args.ticket, [Put(args.name, args.source)]
            )
            if as_json:
                _emit_json(result.as_dict())
            else:
                info = result.attachments[args.name]
                print(f"批次 {result.commit_id} 已确认：{args.ticket} / {args.name}")
                print(f"  SHA-256: {info.sha256}")
                print(f"  大小: {info.size} 字节")
            return 0

        if args.command == "remove":
            result = remove_attachment(args.root, args.ticket, args.name)
            if as_json:
                _emit_json(result.as_dict())
            else:
                print(f"批次 {result.commit_id} 已确认：{args.ticket} / {args.name} 已撤下")
            return 0

        if args.command == "commit":
            ops = _load_manifest(args.manifest)
            result = commit_batch(args.root, args.ticket, ops)
            if as_json:
                _emit_json(result.as_dict())
            else:
                print(f"批次 {result.commit_id} 已整体确认（{result.operations} 个操作）")
                print(f"  登记/替换: {', '.join(result.put) or '-'}")
                print(f"  撤下: {', '.join(result.removed) or '-'}")
            return 0

        if args.command == "list":
            items = list_attachments(args.root, args.ticket, view=args.view_id)
            if as_json:
                _emit_json([item.as_dict() for item in items])
            else:
                scope = f"视图 {args.view_id}" if args.view_id else f"工单 {args.ticket or '(唯一)'}"
                print(f"{scope} 共 {len(items)} 个附件：")
                for item in items:
                    print(f"  {item.name}\t{item.size}\t{item.sha256}")
            return 0

        if args.command == "fetch":
            result = fetch_attachment(
                args.root, args.ticket, args.name, args.destination,
                view=args.view_id,
            )
            if as_json:
                _emit_json(result.as_dict())
            else:
                print(f"已逐字节取回: {result.path}")
                print(f"  大小: {result.size}；SHA-256: {result.sha256}")
            return 0

        if args.command == "save-view":
            info = save_view(args.root, args.ticket, view_id=args.view_id)
            if as_json:
                _emit_json(info.as_dict())
            else:
                print(f"视图编号: {info.id}（工单 {info.ticket}，{len(info.attachments)} 个附件）")
            return 0

        if args.command == "views":
            infos = list_views(args.root, args.ticket, include_released=args.all)
            if as_json:
                _emit_json([info.as_dict() for info in infos])
            else:
                for info in infos:
                    state = "已释放" if info.released else "可用"
                    print(f"  {info.id}\t{info.ticket}\t{state}\t"
                          f"{len(info.attachments)} 个附件")
            return 0

        if args.command == "release-view":
            info = release_view(args.root, args.view_id)
            if as_json:
                _emit_json(info.as_dict())
            else:
                print(f"视图 {info.id} 已释放，编号不可继续打开")
            return 0

        if args.command == "restore":
            result = restore_view(args.root, args.view_id, ticket=args.ticket)
            if as_json:
                _emit_json(result.as_dict())
            else:
                print(f"视图 {args.view_id} 已整体恢复为工单 {result.ticket} 的当前目录"
                      f"（批次 {result.commit_id}）")
            return 0

        if args.command == "compact":
            report = compact_library(args.root)
            if as_json:
                _emit_json(report.as_dict())
            else:
                print("整理完成：")
                print(f"  删除无引用原件: {report.removed_blobs} 个 / "
                      f"{report.removed_blob_bytes} 字节")
                print(f"  清理临时文件: {report.removed_temp_files} 个 / "
                      f"{report.removed_temp_bytes} 字节；索引临时件 "
                      f"{report.removed_index_temps} 个")
                print(f"  保留原件: {report.live_blobs} 个 / "
                      f"{report.live_blob_bytes} 字节")
                print(f"  库逻辑长度: {report.logical_bytes_before} -> "
                      f"{report.logical_bytes_after} 字节（回收 "
                      f"{report.reclaimed_bytes} 字节）")
            return 0

        if args.command == "stats":
            stats = library_stats(args.root)
            if as_json:
                _emit_json(stats.as_dict())
            else:
                print(json.dumps(stats.as_dict(), ensure_ascii=False, indent=2,
                                sort_keys=True, default=str))
            return 0

        if args.command == "verify":
            report = verify_library(args.root)
            if as_json:
                _emit_json(report.as_dict())
            else:
                if report.ok:
                    print(f"校验通过：{report.checked} 个可达 blob 全部完整")
                else:
                    print("校验发现问题：", file=sys.stderr)
                    for error in report.errors:
                        print(f"  - {error}", file=sys.stderr)
            return 0 if report.ok else 3

    except ViewReleased as exc:
        print(f"视图已释放：{exc}", file=sys.stderr)
        return 4
    except ViewNotFound as exc:
        print(f"视图不存在：{exc}", file=sys.stderr)
        return 4
    except (LibraryNotFound, TicketNotFound, AttachmentNotFound) as exc:
        print(f"找不到所需对象：{exc}", file=sys.stderr)
        return 4
    except BlobIntegrityError as exc:
        print(f"原件完整性错误：{exc}", file=sys.stderr)
        return 3
    except ConsultCorruptError as exc:
        print(f"会诊库索引损坏：{exc}", file=sys.stderr)
        return 3
    except ConsultLockTimeout as exc:
        print(f"维护锁超时：{exc}", file=sys.stderr)
        return 2
    except BatchValidationError as exc:
        print(f"批次参数错误：{exc}", file=sys.stderr)
        return 2
    except ConsultError as exc:
        print(f"会诊库错误：{exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"错误：找不到文件：{exc.filename}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"清单 JSON 解析失败：{exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"文件 I/O 错误：{exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"参数错误：{exc}", file=sys.stderr)
        return 2

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2


__all__ = [
    # constants
    "FORMAT_NAME", "FORMAT_VERSION", "STATE_FILENAME", "LOCK_FILENAME",
    "BLOBS_DIRNAME", "TMP_DIRNAME", "META_DIRNAME", "DEFAULT_CHUNK",
    "DEFAULT_LOCK_TIMEOUT", "AUTO_VIEW_PREFIX",
    # errors
    "ConsultError", "LibraryNotFound", "ConsultCorruptError",
    "ConsultLockTimeout", "BatchValidationError", "TicketNotFound",
    "AttachmentNotFound", "ViewNotFound", "ViewReleased", "ViewIdExists",
    "BlobIntegrityError",
    # records
    "BlobRef", "AttachmentInfo", "Op", "Put", "Remove", "ViewInfo",
    "ViewHandle",
    "BatchResult", "ExportResult", "CompactReport", "LibraryStats",
    "VerifyReport", "BatchBuilder",
    # core
    "ConsultLibrary", "ConsultStore", "ConsultationLibrary", "ConsultLib",
    "open_library", "commit_batch", "register_attachment", "remove_attachment",
    "list_tickets", "list_attachments", "get_attachment", "fetch_attachment",
    "save_view", "get_view", "open_view", "list_views", "release_view",
    "restore_view", "compact_library", "library_stats", "verify_library",
    # helpers
    "load_state", "publish_state", "stage_blob", "hash_file",
    "coerce_op", "validate_attachment_name", "validate_ticket",
    "exclusive_lock", "iter_library_files", "now_iso",
    # cli
    "main",
]


if __name__ == "__main__":  # pragma: no cover
    import sys

    raise SystemExit(main(sys.argv[1:]))


