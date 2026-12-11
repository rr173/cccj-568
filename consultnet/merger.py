# -*- coding: utf-8 -*-
"""在线合流编排器（运行在乙站网络服务进程内的后台线程）。

时间线（与验收要求对齐）::

    1. 校验值班员选定的两份起始视图内容完全相同 -> 冻结共同清单；
    2. 反复取甲/乙当前目录快照，按三方规则判定；
    3. 把判定需要的甲侧原件经 ``GET /v1/blobs/<sha>`` 以全局
       令牌桶限速（默认 2 MiB/s）复制进乙站内容寻址库；
    4. 在乙站写入门禁 + 库 flock 内原子发布合并目录（pending 项留册）；
    5. 请甲站在其写入门禁内做台账长度校验并切换为代理到乙站；
       若甲站在快照后又确认了批次（台账长度前进），整轮收敛重试，
       直到切换点与最后一次合并所用甲站快照严格一致；
    6. 切换后甲站所有 ``/v1/`` 请求（含在途/新批次）透明代理到乙站，
       新批次直接作用于合并工单。

甲站关停并卸下存储后，乙站作业记录与已复制 blob 仍完整，可独立提供
保留原件与待核对项的两侧结果。
"""

from __future__ import annotations

import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional

from minidump.consult import stage_blob

from . import DEFAULT_RATE_BYTES_PER_SEC
from .jsonio import HttpError, get_json, json_request, stream_get
from .merge_engine import (
    MergeJobStore,
    NetJournal,
    atomic_write_json,
    build_plan,
    new_job_id,
    normalize_ref,
    now_iso,
    ref_map,
    canonical_fingerprint,
    apply_merge_plan,
    blob_exists,
)
from .ratelimit import RateLimiter, ThrottledReader


class MergeJobError(RuntimeError):
    pass


def _view_map_from_http(view: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return ref_map(view.get("attachments") or [])


def start_job(server: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    """校验输入、创建作业记录并启动后台合流线程；返回作业记录。"""
    a_url = str(body.get("a_url") or server.config.get("peer_a_url", "")).rstrip("/")
    a_ticket = str(body.get("a_ticket") or "").strip()
    b_ticket = str(body.get("b_ticket") or server.default_ticket or "").strip()
    a_view = str(body.get("a_view") or body.get("a_view_id") or "").strip()
    b_view = str(body.get("b_view") or body.get("b_view_id") or "").strip()
    if not a_url:
        raise MergeJobError("缺少甲站地址 a_url")
    if not a_ticket or not b_ticket:
        raise MergeJobError("必须选择甲、乙两张工单（a_ticket/b_ticket）")
    if not a_view or not b_view:
        raise MergeJobError("必须选择两站保存的起始视图编号（a_view/b_view）")
    rate_bps = int(body.get("rate_bps") or server.config.get(
        "merge_rate_bps", DEFAULT_RATE_BYTES_PER_SEC))
    if rate_bps <= 0:
        raise MergeJobError("rate_bps 必须为正数")

    # 乙站起始视图（本地库）。
    b_info = server.lib.get_view(b_view)
    if b_info.ticket != b_ticket:
        raise MergeJobError(
            f"乙站视图 {b_view} 属于工单 {b_info.ticket!r}，与所选 {b_ticket!r} 不一致")
    baseline_b = {n: {"sha256": i.sha256, "size": i.size}
                  for n, i in b_info.attachments.items()}

    # 甲站起始视图（网络取回；响应为 {"ok":true,"view":{...}}）。
    a_view_url = f"{a_url}/v1/views/{urllib.parse.quote(a_view)}"
    a_view_doc = get_json(a_view_url, timeout=30.0)
    a_view_data = a_view_doc.get("view", a_view_doc)
    if str(a_view_data.get("ticket")) != a_ticket:
        raise MergeJobError(
            f"甲站视图 {a_view} 属于工单 {a_view_data.get('ticket')!r}，"
            f"与所选 {a_ticket!r} 不一致")
    baseline_a = _view_map_from_http(a_view_data)

    fp_a = canonical_fingerprint(baseline_a)
    fp_b = canonical_fingerprint(baseline_b)
    if fp_a != fp_b or set(baseline_a) != set(baseline_b):
        raise MergeJobError(
            "两份起始视图内容不一致，不能作为同一份共同清单合流："
            f"甲指纹 {fp_a} / 乙指纹 {fp_b}")

    job_id = new_job_id()
    job: Dict[str, Any] = {
        "id": job_id,
        "status": "queued",
        "phase": "queued",
        "error": None,
        "target_station": server.station_id,
        "a": {"base_url": a_url, "station_id": "A", "ticket": a_ticket,
              "view_id": a_view, "view_fingerprint": fp_a},
        "b": {"station_id": server.station_id, "ticket": b_ticket,
              "view_id": b_view, "view_fingerprint": fp_b},
        "rate_bps": rate_bps,
        "baseline": baseline_b,
        "baseline_fingerprint": fp_b,
        "plan": [],
        "items": [],
        "counts": {"total": 0},
        "imported_a_entries": [],
        "a_journal_len": 0,
        "resolved_count": 0,
        "progress": {
            "phase": "queued", "items_total": 0, "items_decided": 0,
            "blobs_replicated": 0, "replicated_bytes": 0,
            "throttled_bytes": 0, "current_name": None,
            "started_at": now_iso(), "updated_at": now_iso(),
            "pending_remaining": 0,
        },
        "cutover": None,
        "created_at": now_iso(),
    }
    server.store.create(job)
    server.store.add_event(job_id, {"event": "job-created",
                                    "a_url": a_url, "rate_bps": rate_bps,
                                    "baseline_items": len(baseline_b)})

    thread = threading.Thread(target=_run_safe, args=(server, job_id),
                              name=f"merge-{job_id}", daemon=True)
    thread.start()
    server.merge_threads[job_id] = thread
    return server.store.load(job_id)


def _run_safe(server: Any, job_id: str) -> None:
    try:
        run_merge(server, job_id)
    except Exception as exc:  # noqa: BLE001 - 作业记录失败原因，不拖垮服务
        import traceback
        try:
            job = server.store.load(job_id)
            job["status"] = "failed"
            job["phase"] = "failed"
            job["error"] = f"{type(exc).__name__}: {exc}"
            job["traceback"] = traceback.format_exc()[-4000:]
            job["progress"]["phase"] = "failed"
            server.store.save(job)
            server.store.add_event(job_id, {"event": "job-failed",
                                            "error": str(exc)})
        except Exception:
            pass
        server.log_exception(f"merge job {job_id} failed", exc)


# ---------------------------------------------------------------------------
# 限速复制
# ---------------------------------------------------------------------------

class _ProgressSaver(threading.Thread):
    """复制期间每 0.5s 把限速/字节进度刷到 job.json，供值班界面与验收轮询。"""

    def __init__(self, server: Any, job: Dict[str, Any],
                 limiter: RateLimiter, stop: threading.Event):
        super().__init__(name="merge-progress", daemon=True)
        self.server = server
        self.job = job
        self.limiter = limiter
        self.stop_event = stop

    def run(self) -> None:
        last_bytes = 0
        while not self.stop_event.wait(0.5):
            try:
                stats = self.limiter.stats()
                self.job["progress"]["throttled_bytes"] = stats["paced_bytes"]
                self.job["progress"]["rate_bps"] = stats["rate_bps"]
                self.job["progress"]["wait_seconds"] = stats["wait_seconds"]
                self.job["progress"]["updated_at"] = now_iso()
                self.server.store.save(self.job)
                last_bytes = stats["paced_bytes"]
            except Exception:
                pass


def copy_blob_by_sha(server: Any, a_url: str, sha: str, size: int,
                     limiter: RateLimiter, job: Dict[str, Any],
                     name: str) -> Dict[str, Any]:
    """从甲站按内容寻址取回一个 blob，限速流式写入乙站 blob 库。"""
    if blob_exists(server.lib.root, sha):
        # 本地已有同内容 blob（内容寻址去重），不计合流流量。
        job["progress"]["blobs_replicated"] = int(
            job["progress"].get("blobs_replicated", 0)) + 0
        return {"sha256": sha, "size": size, "reused_local": True,
                "wire_bytes": 0, "elapsed": 0.0}

    url = f"{a_url}/v1/blobs/{urllib.parse.quote(sha)}"
    start = time.monotonic()
    bytes_before = limiter.paced_bytes
    wait_before = limiter.wait_seconds
    job["progress"]["current_name"] = name
    job["progress"]["phase"] = "replicating"
    server.store.save(job)
    server.store.add_event(job["id"], {
        "event": "blob-copy-start", "name": name, "sha256": sha, "size": size,
        "rate_bps": limiter.rate,
    })

    with stream_get(url, timeout=600.0) as (resp, _conn):
        reader = ThrottledReader(resp, limiter)
        staged = stage_blob(server.lib.root, reader)

    elapsed = time.monotonic() - start
    wire = limiter.paced_bytes - bytes_before
    waited = limiter.wait_seconds - wait_before
    if staged.sha256 != sha or int(staged.size) != int(size):
        raise MergeJobError(
            f"复制原件 {name} 校验失败: 期望 {sha}:{size}，"
            f"实际 {staged.sha256}:{staged.size}")

    job["progress"]["blobs_replicated"] = int(
        job["progress"].get("blobs_replicated", 0)) + 1
    job["progress"]["replicated_bytes"] = int(
        job["progress"].get("replicated_bytes", 0)) + int(size)
    job["progress"]["throttled_bytes"] = limiter.paced_bytes
    job["progress"]["current_name"] = None
    server.store.save(job)
    server.store.add_event(job["id"], {
        "event": "blob-copy-done", "name": name, "sha256": sha, "size": size,
        "wire_bytes": wire, "elapsed_seconds": round(elapsed, 3),
        "throttle_wait_seconds": round(waited, 3),
        "observed_bps": int(wire / elapsed) if elapsed > 0 else None,
    })
    return {"sha256": staged.sha256, "size": staged.size,
            "reused_local": False, "wire_bytes": wire, "elapsed": elapsed}


def collect_a_refs(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """收集需要从甲站取得的全部引用（待核对甲侧 / 采用甲 / 共识且本地缺失）。"""
    wanted: Dict[str, Dict[str, Any]] = {}
    for item in items:
        candidates: List[Optional[Dict[str, Any]]] = []
        if item.get("pending"):
            candidates.append(item.get("a"))
        elif item.get("classification") == "adopt_a":
            candidates.append(item.get("final"))
        elif item.get("classification") == "consensus":
            # 共识结果在乙站当前目录中，理论上 blob 已在本地；仍兜底检查。
            candidates.append(item.get("final"))
        for ref in candidates:
            if ref and ref.get("sha256"):
                wanted[ref["sha256"]] = {
                    "sha256": ref["sha256"], "size": int(ref["size"]),
                    "name": item["name"],
                }
    return list(wanted.values())


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def run_merge(server: Any, job_id: str) -> Dict[str, Any]:
    store: MergeJobStore = server.store
    job = store.load(job_id)
    a = job["a"]
    b = job["b"]
    a_url = a["base_url"].rstrip("/")
    a_ticket = a["ticket"]
    b_ticket = b["ticket"]
    baseline = job["baseline"]
    limiter = RateLimiter(job["rate_bps"])

    job["status"] = "running"
    job["phase"] = "snapshot"
    job["progress"]["phase"] = "snapshot"
    store.save(job)
    store.add_event(job_id, {"event": "merge-running", "rate_bps": job["rate_bps"]})

    stop_reporter = threading.Event()
    reporter = _ProgressSaver(server, job, limiter, stop_reporter)
    reporter.start()

    try:
        max_rounds = 200
        for round_no in range(1, max_rounds + 1):
            # 1) 甲站权威快照（其写入门禁内一致读取目录与台账长度）。
            snap_url = (f"{a_url}/admin/snapshot?ticket="
                        f"{urllib.parse.quote(a_ticket)}")
            a_snap = get_json(snap_url, timeout=30.0)
            a_directory = a_snap.get("directory") or []
            a_entries = a_snap.get("entries") or []
            a_len = int(a_snap.get("journal_len", len(a_entries)))

            # 2) 用本轮快照做一次计划，决定要复制哪些甲侧 blob。
            b_now = server.lib.list_attachments(b_ticket)
            plan = build_plan(baseline, a_directory, b_now)
            job["plan"] = plan["items"]
            job["counts"] = plan["counts"]
            job["progress"]["items_total"] = plan["counts"]["total"]
            job["progress"]["items_decided"] = plan["counts"]["total"]
            job["progress"]["pending_remaining"] = plan["counts"]["pending"]
            job["a_journal_len"] = a_len
            store.save(job)

            # 3) 限速复制甲侧所需原件（慢路径，不持任何写锁）。
            for ref in collect_a_refs(plan["items"]):
                if not blob_exists(server.lib.root, ref["sha256"]):
                    copy_blob_by_sha(server, a_url, ref["sha256"], ref["size"],
                                     limiter, job, ref["name"])

            # 4) 乙站门禁内权威发布：用最新乙站目录重算，避免覆盖在途乙批次。
            applied = server.authoritative_apply(
                job, baseline, a_snap)
            if not applied["ok"]:
                # 竞争导致仍缺 blob：补齐后重试发布（同一甲快照）。
                for missing in applied["missing_blobs"]:
                    _name, sha = missing.rsplit(":", 1)
                    size = 0
                    for it in job["items"]:
                        for side in ("a", "b"):
                            r = (it.get(side) or {})
                            if r.get("sha256") == sha:
                                size = int(r.get("size", 0))
                    copy_blob_by_sha(server, a_url, sha, size, limiter, job,
                                     _name)
                applied = server.authoritative_apply(
                    job, baseline, a_snap)
                if not applied["ok"]:
                    raise MergeJobError(
                        f"乙站合并发布仍缺少原件: {applied['missing_blobs']}")

            job["items"] = applied["items"]
            job["counts"] = applied["counts"]
            job["imported_a_entries"] = a_entries
            job["a_journal_len"] = a_len
            job["progress"]["pending_remaining"] = applied["counts"]["pending"]
            job["progress"]["phase"] = "cutover"
            store.save(job)
            store.add_event(job_id, {
                "event": "merged-applied", "round": round_no,
                "merged_count": applied["result"]["merged_count"],
                "pending": applied["counts"]["pending"],
                "a_journal_len": a_len,
            })

            # 5) 甲站切换代理；台账前进则 409，下一轮收敛。
            cutover_body = {
                "expect_journal_len": a_len,
                "target_url": server.advertise_url,
                "merged_ticket": b_ticket,
                "merge_id": job_id,
            }
            try:
                _status, resp, _rh = json_request(
                    "POST", f"{a_url}/admin/cutover", payload=cutover_body,
                    timeout=30.0)
            except HttpError as exc:
                if exc.status == 409:
                    store.add_event(job_id, {
                        "event": "cutover-retry", "round": round_no,
                        "reason": (exc.body or {}).get("reason", "journal_advanced"),
                        "expected": a_len,
                        "actual": (exc.body or {}).get("journal_len"),
                    })
                    time.sleep(0.05)
                    continue
                raise

            if not resp.get("ok"):
                raise MergeJobError(f"甲站接管切换被拒绝: {resp}")

            job["status"] = "completed"
            job["phase"] = "done"
            job["error"] = None
            job["cutover"] = {
                "at": now_iso(),
                "a_url": a_url,
                "target_url": server.advertise_url,
                "merged_ticket": b_ticket,
                "a_journal_len": a_len,
                "rounds": round_no,
                "cutover_response": resp,
            }
            job["progress"]["phase"] = "done"
            job["progress"]["updated_at"] = now_iso()
            job["progress"]["throttled_bytes"] = limiter.paced_bytes
            job["progress"]["rate_stats"] = limiter.stats()
            store.save(job)
            store.add_event(job_id, {"event": "cutover-done",
                                     "rounds": round_no,
                                     "throttled_bytes": limiter.paced_bytes,
                                     "rate_stats": limiter.stats()})
            return store.load(job_id)

        raise MergeJobError(f"合流收敛超过最大轮数 {max_rounds}")
    finally:
        stop_reporter.set()
