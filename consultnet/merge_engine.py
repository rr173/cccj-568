# -*- coding: utf-8 -*-
"""合流三方对照引擎与合流作业的持久化。

判定规则（与题面逐条对应）::

    共同清单 B0（值班员选定的、两站内容相同的起始视图）
    甲站当前目录 A，乙站当前目录 B
    以附件名对应，遍历 B0 ∪ A ∪ B 的全部名称：

    * A 与 B 结果相同（都没有该项，或同名原件 SHA-256 相同）-> 采用该结果；
    * A != B 且只有一侧相对共同清单不同 -> 采用该侧结果；
    * A != B 且两侧都相对共同清单不同 -> pending（合并目录中标为待核对，
      两侧原件/撤下状态全部留存，由值班员在合流入口选定最终侧）。

本模块只做纯逻辑与本地持久化；网络编排见 :mod:`consultnet.merger`，
HTTP 暴露见 :mod:`consultnet.station`。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from minidump.consult import (
    ConsultLibrary,
    TicketNotFound,
    exclusive_lock,
    load_state,
    publish_state,
)

from . import MERGE_JOB_PREFIX, SYSTEM_VIEW_PREFIX

REF_RE = re.compile(r"^[0-9a-f]{64}$")
JOB_ID_RE = re.compile(r"^MJ-\d{8}T\d{6}Z-[0-9a-f]{6}$")


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def utc_compact() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def new_job_id() -> str:
    return f"{MERGE_JOB_PREFIX}{utc_compact()}-{secrets.token_hex(3)}"


def sha256_ref(data: bytes) -> Dict[str, Any]:
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def normalize_ref(ref: Any) -> Optional[Dict[str, Any]]:
    """把 AttachmentInfo / dict / None 规范化为 ``{sha256,size}`` 或 None。"""
    if ref is None:
        return None
    if hasattr(ref, "sha256") and hasattr(ref, "size"):
        sha = str(ref.sha256)
        size = int(ref.size)
    elif isinstance(ref, Mapping):
        sha = str(ref["sha256"])
        size = int(ref["size"])
    else:
        raise ValueError(f"无法识别的原件引用: {ref!r}")
    if not REF_RE.match(sha) or size < 0:
        raise ValueError(f"非法原件引用: {sha}:{size}")
    return {"sha256": sha, "size": size}


def ref_map(items: Iterable[Any]) -> Dict[str, Optional[Dict[str, Any]]]:
    """从 AttachmentInfo 列表/字典列表构造 name -> ref（仅存在项）。"""
    out: Dict[str, Dict[str, Any]] = {}
    for item in items:
        if hasattr(item, "name"):
            name = str(item.name)
            ref = normalize_ref(item)
        elif isinstance(item, Mapping):
            name = str(item["name"])
            ref = normalize_ref(item)
        else:
            raise ValueError(f"无法识别的目录项: {item!r}")
        out[name] = ref  # type: ignore[assignment]
    return out


def refs_equal(x: Optional[Mapping[str, Any]], y: Optional[Mapping[str, Any]]) -> bool:
    """两侧结果是否视为同一：都缺失，或同名原件字节相同（SHA-256 一致）。"""
    if x is None and y is None:
        return True
    if x is None or y is None:
        return False
    return str(x["sha256"]) == str(y["sha256"])


def canonical_fingerprint(baseline: Mapping[str, Optional[Mapping[str, Any]]]) -> str:
    """共同起始视图的内容指纹：排序后的 name->sha256 规范化 JSON。"""
    compact = {
        name: (None if ref is None else str(ref["sha256"]))
        for name, ref in sorted(baseline.items())
    }
    payload = json.dumps(compact, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def atomic_write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False,
                         default=str).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp",
                                    dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        try:
            dir_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            except OSError:
                pass
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def read_json_file(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        if default is not None:
            return default
        raise


def append_jsonl(path: Path, record: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True,
                      default=str) + "\n"
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    out: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


# ---------------------------------------------------------------------------
# 三方对照
# ---------------------------------------------------------------------------

CLASS_CONSENSUS = "consensus"      # 两侧一致，采用共同结果
CLASS_ADOPT_A = "adopt_a"          # 仅甲侧偏离共同清单
CLASS_ADOPT_B = "adopt_b"          # 仅乙侧偏离共同清单
CLASS_PENDING = "pending"          # 两侧均偏离，待核对


@dataclass
class ItemDecision:
    name: str
    base: Optional[Dict[str, Any]]
    a: Optional[Dict[str, Any]]
    b: Optional[Dict[str, Any]]
    classification: str
    final: Optional[Dict[str, Any]]
    pending: bool

    def as_dict(self) -> Dict[str, Any]:
        a_state = "present" if self.a is not None else "removed"
        b_state = "present" if self.b is not None else "removed"
        return {
            "name": self.name,
            "classification": self.classification,
            "pending": self.pending,
            "base": self.base,
            "a": self.a,
            "b": self.b,
            "final": self.final,
            "a_changed_from_base": not refs_equal(self.a, self.base),
            "b_changed_from_base": not refs_equal(self.b, self.base),
            "a_equals_b": refs_equal(self.a, self.b),
            "sides": {
                "a": {"state": a_state, "ref": self.a},
                "b": {"state": b_state, "ref": self.b},
            },
            "resolution": None,
        }


def decide_item(name: str, base: Optional[Mapping[str, Any]],
                a: Optional[Mapping[str, Any]],
                b: Optional[Mapping[str, Any]]) -> ItemDecision:
    b_ref = normalize_ref(dict(b)) if b is not None else None
    a_ref = normalize_ref(dict(a)) if a is not None else None
    base_ref = normalize_ref(dict(base)) if base is not None else None

    a_same_base = refs_equal(a_ref, base_ref)
    b_same_base = refs_equal(b_ref, base_ref)
    a_eq_b = refs_equal(a_ref, b_ref)

    if a_eq_b:
        return ItemDecision(name, base_ref, a_ref, b_ref,
                            CLASS_CONSENSUS, a_ref, False)

    a_diff = not a_same_base
    b_diff = not b_same_base
    if a_diff and not b_diff:
        return ItemDecision(name, base_ref, a_ref, b_ref,
                            CLASS_ADOPT_A, a_ref, False)
    if b_diff and not a_diff:
        return ItemDecision(name, base_ref, a_ref, b_ref,
                            CLASS_ADOPT_B, b_ref, False)
    # 双方都与共同清单不同 -> 待核对，不自动采用任何一侧。
    return ItemDecision(name, base_ref, a_ref, b_ref,
                        CLASS_PENDING, None, True)


def build_plan(
    baseline: Mapping[str, Optional[Mapping[str, Any]]],
    a_directory: Sequence[Any],
    b_directory: Sequence[Any],
) -> Dict[str, Any]:
    """对照共同清单逐项合并两站当前目录。

    ``baseline`` 为选定起始视图的 name->ref；两个 directory 可以是
    AttachmentInfo 列表或 ``[{"name","size","sha256"}, ...]``。
    """
    base_map = {name: normalize_ref(ref) if ref is not None else None
                for name, ref in baseline.items()}
    a_map = ref_map(a_directory)
    b_map = ref_map(b_directory)

    names = sorted(set(base_map) | set(a_map) | set(b_map))
    items = [
        decide_item(name, base_map.get(name), a_map.get(name), b_map.get(name))
        for name in names
    ]
    counts = {
        "total": len(items),
        CLASS_CONSENSUS: 0,
        CLASS_ADOPT_A: 0,
        CLASS_ADOPT_B: 0,
        CLASS_PENDING: 0,
        "adopted_present": 0,
        "adopted_removed": 0,
    }
    for item in items:
        counts[item.classification] += 1
        if not item.pending:
            if item.final is None:
                counts["adopted_removed"] += 1
            else:
                counts["adopted_present"] += 1
    return {
        "baseline_fingerprint": canonical_fingerprint(base_map),
        "names": names,
        "items": [item.as_dict() for item in items],
        "counts": counts,
    }


# ---------------------------------------------------------------------------
# 网络层持久化：作业库 / 批次台账 / 接管状态
# ---------------------------------------------------------------------------

class MergeJobStore:
    """``<LIB>/net/merge/jobs/<job-id>/job.json`` 作业记录。

    所有合流产物（判定表、两侧引用、导入的甲站批次、接管信息）都落在
    乙站自己的持久存储里，因此甲站关停并卸下存储后，乙站仍可独立提供
    保留原件与待核对项的两侧结果。
    """

    def __init__(self, lib_root: UnionPath):
        self.root = Path(lib_root) / "net" / "merge" / "jobs"
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, job_id: str) -> Path:
        if not JOB_ID_RE.match(job_id):
            # 宽松一点：允许测试/外部传入的 id，但禁止路径穿越。
            if "/" in job_id or ".." in job_id or "\x00" in job_id:
                raise ValueError(f"非法合流作业编号: {job_id!r}")
        return self.root / job_id / "job.json"

    def create(self, job: Dict[str, Any]) -> Dict[str, Any]:
        jid = job["id"]
        jdir = self.root / jid
        jdir.mkdir(parents=True, exist_ok=True)
        job.setdefault("created_at", now_iso())
        job["updated_at"] = now_iso()
        atomic_write_json(self.path(jid), job)
        return job

    def save(self, job: Dict[str, Any]) -> Dict[str, Any]:
        job["updated_at"] = now_iso()
        atomic_write_json(self.path(job["id"]), job)
        return job

    def load(self, job_id: str) -> Dict[str, Any]:
        data = read_json_file(self.path(job_id), default=None)
        if data is None:
            raise KeyError(f"合流作业不存在: {job_id}")
        return data

    def list_jobs(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not self.root.exists():
            return out
        for jdir in sorted(self.root.iterdir()):
            jp = jdir / "job.json"
            if jp.is_file():
                data = read_json_file(jp, default=None)
                if isinstance(data, dict):
                    out.append({
                        "id": data.get("id"),
                        "status": data.get("status"),
                        "phase": data.get("phase"),
                        "created_at": data.get("created_at"),
                        "updated_at": data.get("updated_at"),
                        "a_ticket": (data.get("a") or {}).get("ticket"),
                        "b_ticket": (data.get("b") or {}).get("ticket"),
                        "pending": (data.get("progress") or {}).get(
                            "pending_remaining"),
                        "counts": data.get("counts"),
                    })
        out.sort(key=lambda x: str(x.get("created_at")), reverse=True)
        return out

    def event_path(self, job_id: str) -> Path:
        return self.root / job_id / "events.jsonl"

    def add_event(self, job_id: str, event: Dict[str, Any]) -> None:
        event = {"ts": now_iso(), "monotonic": time.monotonic(), **event}
        append_jsonl(self.event_path(job_id), event)

    def events(self, job_id: str) -> List[Dict[str, Any]]:
        return read_jsonl(self.event_path(job_id))

    def a_journal_path(self, job_id: str) -> Path:
        return self.root / job_id / "a-journal.jsonl"

    def write_imported_a_entries(self, job_id: str,
                                 entries: Sequence[Mapping[str, Any]]) -> None:
        path = self.a_journal_path(job_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(e, ensure_ascii=False, sort_keys=True, default=str)
                 for e in entries]
        tmp = path.with_name(f".a-journal.{secrets.token_hex(4)}.tmp")
        tmp.write_text("\n".join(lines) + ("\n" if lines else ""),
                       encoding="utf-8")
        os.replace(tmp, path)


class NetJournal:
    """本站网络入口已确认批次的仅追加台账（幂等去重的事实来源）。"""

    def __init__(self, lib_root: UnionPath):
        self.root = Path(lib_root) / "net"
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "journal.jsonl"

    def append(self, record: Mapping[str, Any]) -> None:
        append_jsonl(self.path, record)

    def entries(self) -> List[Dict[str, Any]]:
        return read_jsonl(self.path)


class CutoverState:
    """甲站接管代理状态（``net/cutover.json``）。

    ``mode=local`` 时本站直接读写自己的工单库；``mode=proxy`` 时所有
    ``/v1/`` 客户请求透传到乙站合并工单。管理接口与健康检查始终本地可用。
    """

    def __init__(self, lib_root: UnionPath):
        self.path = Path(lib_root) / "net" / "cutover.json"
        self.data: Dict[str, Any] = read_json_file(self.path, default={}) or {}
        self.mode = str(self.data.get("mode", "local"))
        self.target_url = self.data.get("target_url")
        self.merged_ticket = self.data.get("merged_ticket")
        self.merge_id = self.data.get("merge_id")
        self.updated_at = self.data.get("updated_at")

    def as_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "target_url": self.target_url,
            "merged_ticket": self.merged_ticket,
            "merge_id": self.merge_id,
            "updated_at": self.updated_at,
        }

    def save_proxy(self, *, target_url: str, merged_ticket: str,
                   merge_id: str) -> Dict[str, Any]:
        self.data = {
            "mode": "proxy",
            "target_url": target_url,
            "merged_ticket": merged_ticket,
            "merge_id": merge_id,
            "updated_at": now_iso(),
        }
        atomic_write_json(self.path, self.data)
        self.mode = "proxy"
        self.target_url = target_url
        self.merged_ticket = merged_ticket
        self.merge_id = merge_id
        self.updated_at = self.data["updated_at"]
        return self.as_dict()


# 类型别名（避免在注解里反复 import Path）
UnionPath = Any


# ---------------------------------------------------------------------------
# 乙站合并工单的原子状态写入
# ---------------------------------------------------------------------------

def blob_exists(lib_root: UnionPath, sha256: str) -> bool:
    from minidump.consult import blob_path
    return (Path(lib_root) / "blobs" / sha256[:2] / sha256).is_file()


def _system_view_id(job_id: str, side: str) -> str:
    suffix = job_id.removeprefix(MERGE_JOB_PREFIX).replace("-", "").replace("T", "")[:16]
    vid = f"{SYSTEM_VIEW_PREFIX}{suffix}-{side}"
    return vid[:64]


def apply_merge_plan(
    lib_root: UnionPath,
    ticket: str,
    plan_items: Sequence[Mapping[str, Any]],
    job_id: str,
    *,
    a_snapshot_directory: Optional[Sequence[Mapping[str, Any]]] = None,
    b_directory: Optional[Sequence[Mapping[str, Any]]] = None,
    import_a_entries: Optional[Sequence[Mapping[str, Any]]] = None,
    store: Optional[MergeJobStore] = None,
) -> Dict[str, Any]:
    """在乙站库的单一临界区内把合并结果发布为工单当前目录。

    * 非 pending 项按判定结果写入附件引用（adopt/consensus）；
    * pending 项不进入当前目录，保留在作业记录中等待值班员裁决；
    * 为两侧权威快照各写一个系统保留视图，钉住全部相关 blob（整理安全）；
    * 导入甲站接管前已确认批次台账（编号相同也按来源分别保留）。

    调用方必须持有站点的写入门禁（``StationServer.write_gate``），本函数
    再取库的跨进程 flock，与常规批次提交互斥。
    """
    root = Path(lib_root)
    missing: List[str] = []
    merged_map: Dict[str, Dict[str, Any]] = {}
    for item in plan_items:
        if bool(item.get("pending")):
            continue
        ref = item.get("final")
        if ref is None:
            continue
        ref = normalize_ref(ref)
        if not blob_exists(root, ref["sha256"]):
            missing.append(f"{item['name']}:{ref['sha256']}")
            continue
        merged_map[str(item["name"])] = ref

    if missing:
        return {"ok": False, "missing_blobs": sorted(set(missing)),
                "merged_count": len(merged_map)}

    with exclusive_lock(root, timeout=120.0):
        state = load_state(root)
        tickets = state.setdefault("tickets", {})
        tstate = tickets.get(ticket)
        if tstate is None:
            raise TicketNotFound(ticket)

        tstate["attachments"] = merged_map
        tstate["rev"] = int(tstate.get("rev", 0)) + 1
        state["seq"] = int(state.get("seq", 0)) + 1

        # 系统保留视图：钉住甲/乙两侧快照引用的全部原件。
        views = state.setdefault("views", {})
        for side, directory in (("A", a_snapshot_directory),
                               ("B", b_directory)):
            if directory is None:
                continue
            refs = ref_map(directory)
            vid = _system_view_id(job_id, side)
            views[vid] = {
                "id": vid,
                "ticket": ticket,
                "seq": int(tstate.get("head_seq", state.get("seq", 0))),
                "created_at": now_iso(),
                "released": False,
                "released_at": None,
                "system": f"merge-{job_id}-side-{side}",
                "attachments": {name: dict(ref) for name, ref in refs.items()
                                if ref is not None},
            }

        publish_state(root, state)

    if store is not None and import_a_entries is not None:
        store.write_imported_a_entries(job_id, import_a_entries)

    return {
        "ok": True,
        "ticket": ticket,
        "merged_count": len(merged_map),
        "pending_count": sum(1 for i in plan_items if i.get("pending")),
        "system_views": [_system_view_id(job_id, "A"),
                         _system_view_id(job_id, "B")],
    }


def resolve_pending_item(
    lib_root: UnionPath,
    ticket: str,
    job: Dict[str, Any],
    name: str,
    choice: str,
    journal: Optional[NetJournal] = None,
) -> Dict[str, Any]:
    """值班员在合流入口对一个待核对项选定 ``a``/``b`` 侧作为最终结果。"""
    if choice not in ("a", "b"):
        raise ValueError("choice 必须是 'a' 或 'b'")
    item = next((it for it in job.get("items", []) if it["name"] == name), None)
    if item is None:
        raise KeyError(f"合流作业 {job['id']} 中没有附件 {name!r}")
    if not item.get("pending"):
        raise ValueError(f"附件 {name!r} 不是待核对项")
    if item.get("resolution"):
        raise RuntimeError(
            f"附件 {name!r} 已经裁决为 {item['resolution'].get('choice')}")

    side = item["sides"][choice]
    root = Path(lib_root)
    ref = side.get("ref")
    if side["state"] == "present":
        ref = normalize_ref(ref)
        if not blob_exists(root, ref["sha256"]):
            raise FileNotFoundError(
                f"选定侧原件不在乙站存储中: {name} {ref['sha256']}")

    with exclusive_lock(root, timeout=120.0):
        state = load_state(root)
        tstate = state["tickets"][ticket]
        current = dict(tstate.get("attachments", {}))
        if side["state"] == "present":
            current[name] = dict(ref)  # type: ignore[arg-type]
        else:
            current.pop(name, None)
        tstate["attachments"] = current
        tstate["rev"] = int(tstate.get("rev", 0)) + 1
        state["seq"] = int(state.get("seq", 0)) + 1
        publish_state(root, state)

    resolution = {
        "choice": choice,
        "at": now_iso(),
        "final_state": side["state"],
        "final": ref,
    }
    item["resolution"] = resolution
    item["pending"] = False
    item["classification"] = f"resolved_{choice}"
    item["final"] = ref
    job["resolved_count"] = int(job.get("resolved_count", 0)) + 1
    if all(not it.get("pending") for it in job.get("items", [])):
        job["status"] = "resolved"
    if journal is not None:
        journal.append({
            "uid": hashlib.sha256(
                f"{job['id']}|{name}|{choice}|{time.time_ns()}".encode()
            ).hexdigest()[:16],
            "ts": now_iso(),
            "station": "B",
            "type": "merge_resolution",
            "job_id": job["id"],
            "ticket": ticket,
            "name": name,
            "choice": choice,
            "final_state": side["state"],
            "ref": ref,
        })
    return item


def library_for(root: UnionPath) -> ConsultLibrary:
    return ConsultLibrary(root)
