# -*- coding: utf-8 -*-
"""会诊库网络服务（甲站/乙站共用同一份代码，以环境/参数区分角色）。

客户入口（两站在接管前各自服务本站工单；甲站接管后把 ``/v1/`` 透明
代理到乙站合并工单）::

    GET  /health
    GET  /v1/station
    GET  /v1/tickets
    GET  /v1/tickets/<ticket>/directory[?view=V]
    GET  /v1/tickets/<ticket>/attachments/<name>/bytes[?view=V]
    PUT  /v1/tickets/<ticket>/attachments/<name>/bytes        （流式单原件批次）
    GET  /v1/tickets/<ticket>/views
    POST /v1/tickets/<ticket>/views                            （保存起始视图）
    GET  /v1/views/<vid>
    POST /v1/tickets/<ticket>/batches                          （原子多操作批次）
    GET  /v1/tickets/<ticket>/history
    GET  /v1/blobs/<sha256>                                    （内容寻址取原件）

在线合流入口的数据面/控制面（作业持久化在乙站存储内）::

    GET  /v1/merge/jobs
    POST /v1/merge/jobs                                        （创建并启动合流）
    GET  /v1/merge/jobs/<jid>
    POST /v1/merge/jobs/<jid>/resolve                          （裁决待核对项）
    GET  /v1/merge/jobs/<jid>/items/<name>/side/<a|b>
    GET  /v1/merge/jobs/<jid>/items/<name>/side/<a|b>/bytes

站点间管理接口::

    GET  /admin/snapshot?ticket=<t>      （写入门禁内的目录+台账一致快照）
    POST /admin/cutover                  （台账长度校验后切换为代理）
    GET  /admin/status

仅依赖 Python 标准库 + 仓库内 ``minidump.consult``。
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import threading
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, quote, unquote, urlsplit

from minidump.consult import (
    AttachmentNotFound,
    BatchValidationError,
    ConsultLibrary,
    Put,
    Remove,
    TicketNotFound,
    ViewNotFound,
    ViewReleased,
    blob_path,
    validate_attachment_name,
)

from . import DEFAULT_RATE_BYTES_PER_SEC, DEFAULT_TICKET
from .jsonio import HttpError, forward_response, split_url
from .merge_engine import (
    CutoverState,
    MergeJobStore,
    NetJournal,
    now_iso,
    resolve_pending_item,
)
from .ratelimit import LengthLimitedReader

# merger 在模块级导入；merger 不导入 station，无循环依赖。
from .merger import start_job


# ---------------------------------------------------------------------------
# 服务对象
# ---------------------------------------------------------------------------

class StationServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple, handler: type, *,
                 root: str, station_id: str, station_name: str,
                 advertise_url: str, default_ticket: Optional[str],
                 merge_rate_bps: int):
        super().__init__(address, handler)
        self.root = Path(os.path.abspath(root))
        self.lib = ConsultLibrary(self.root)
        self.station_id = station_id
        self.station_name = station_name
        self.advertise_url = advertise_url.rstrip("/")
        self.default_ticket = default_ticket
        self.merge_rate_bps = int(merge_rate_bps)
        self.config = {
            "root": str(self.root),
            "station_id": station_id,
            "station_name": station_name,
            "advertise_url": self.advertise_url,
            "default_ticket": default_ticket,
            "merge_rate_bps": self.merge_rate_bps,
        }
        self.store = MergeJobStore(self.root)
        self.journal = NetJournal(self.root)
        self.cutover = CutoverState(self.root)
        # 所有批次提交、甲站快照/切换、乙站合并发布/裁决共用同一进程内门禁，
        # 与库的跨进程 flock 构成固定加锁顺序（gate -> flock）。
        self.write_gate = threading.Lock()
        self.merge_threads: Dict[str, threading.Thread] = {}
        self.idem: Dict[str, Dict[str, Any]] = {}
        self._rebuild_idempotency()

    def _rebuild_idempotency(self) -> None:
        for entry in self.journal.entries():
            key = entry.get("idempotency_key")
            response = entry.get("response")
            if key and isinstance(response, dict):
                self.idem[str(key)] = response

    def log_exception(self, message: str, exc: BaseException) -> None:
        print(f"[station-{self.station_id}] {message}: {type(exc).__name__}: {exc}",
              file=sys.stderr, flush=True)
        traceback.print_exc(file=sys.stderr)

    def pending_items(self, ticket: str) -> list:
        """汇总本工单所有未裁决的待核对项（来自乙站持久化的合流作业）。"""
        pending: list = []
        try:
            for summary in self.store.list_jobs():
                jid = summary.get("id")
                if not jid:
                    continue
                try:
                    job = self.store.load(jid)
                except KeyError:
                    continue
                if (job.get("b") or {}).get("ticket") != ticket:
                    continue
                for item in job.get("items", []):
                    if item.get("pending") and not item.get("resolution"):
                        pending.append({
                            **{k: item[k] for k in (
                                "name", "classification", "base", "a", "b",
                                "sides", "a_changed_from_base",
                                "b_changed_from_base", "a_equals_b")
                               if k in item},
                            "merge_id": jid,
                        })
        except Exception as exc:  # noqa: BLE001 - 目录查询不能因合流册异常而失败
            print(f"[station-{self.station_id}] pending scan failed: {exc}",
                  file=sys.stderr, flush=True)
        return pending

    def authoritative_apply(self, job: Dict[str, Any], baseline: Dict[str, Any],
                             a_snapshot: Dict[str, Any]) -> Dict[str, Any]:
        """在写入门禁内用最新乙站目录重算并原子发布合并结果。"""
        from .merge_engine import apply_merge_plan, build_plan

        with self.write_gate:
            b_ticket = job["b"]["ticket"]
            b_items = self.lib.list_attachments(b_ticket)
            plan = build_plan(baseline, a_snapshot.get("directory") or [], b_items)
            result = apply_merge_plan(
                self.root, b_ticket, plan["items"], job["id"],
                a_snapshot_directory=a_snapshot.get("directory") or [],
                b_directory=b_items,
                import_a_entries=a_snapshot.get("entries") or [],
                store=self.store,
            )
            return {
                "ok": bool(result.get("ok")),
                "missing_blobs": result.get("missing_blobs", []),
                "result": result,
                "items": plan["items"],
                "counts": plan["counts"],
            }


# ---------------------------------------------------------------------------
# HTTP Handler
# ---------------------------------------------------------------------------

class StationHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: StationServer

    server_version = "ConsultNetStation/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("CONSULTNET_ACCESS_LOG"):
            sys.stderr.write(
                f"[station-{self.server.station_id}] {self.address_string()} "
                f"{fmt % args}\n")
            sys.stderr.flush()

    # -- 基础收发 ----------------------------------------------------------

    def _send_json(self, obj: Any, status: int = 200,
                   headers: Optional[Dict[str, str]] = None) -> None:
        payload = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, str(value))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except BrokenPipeError:
            pass
        self.close_connection = True

    def _send_error_json(self, status: int, code: str, message: str,
                         extra: Optional[Dict[str, Any]] = None) -> None:
        body = {"ok": False, "error": {"code": code, "message": message,
                                        "status": status}}
        if extra:
            body.update(extra)
        self._send_json(body, status=status)

    def _read_raw(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _read_json(self) -> Dict[str, Any]:
        raw = self._read_raw()
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise BatchValidationError(f"请求体不是合法 JSON: {exc}")
        if not isinstance(data, dict):
            raise BatchValidationError("请求体必须是 JSON 对象")
        return data

    def _send_blob_file(self, path: Path, *, sha256: Optional[str] = None,
                        size: Optional[int] = None,
                        download_name: Optional[str] = None,
                        status: int = 200) -> None:
        if not path.is_file():
            self._send_error_json(404, "blob_missing", f"原件文件缺失: {path.name}")
            return
        file_size = path.stat().st_size
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(file_size))
        self.send_header("Connection", "close")
        if sha256:
            self.send_header("X-SHA256", sha256)
        if size is not None:
            self.send_header("X-Size", str(size))
        if download_name:
            self.send_header("Content-Disposition",
                             f'attachment; filename*=UTF-8\'\'{quote(download_name)}')
        self.end_headers()
        try:
            with open(path, "rb") as handle:
                while True:
                    block = handle.read(1 << 20)
                    if not block:
                        break
                    self.wfile.write(block)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def _proxy_to_cutover(self, method: str) -> None:
        target = self.server.cutover.target_url
        if not target:
            self._send_error_json(500, "cutover_misconfigured",
                                   "甲站处于 proxy 模式但没有目标地址")
            return
        raw = self._read_raw() if method in ("POST", "PUT", "PATCH") else None
        url = target.rstrip("/") + self.path
        scheme, host, port, path = split_url(url)
        headers: Dict[str, str] = {}
        for key in ("Content-Type", "Accept", "Idempotency-Key",
                    "X-Idempotency-Key", "X-Request-Id"):
            value = self.headers.get(key)
            if value:
                headers[key] = value
        if raw is not None:
            headers["Content-Length"] = str(len(raw))
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=180)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=180)
            try:
                conn.request(method, path, body=raw, headers=headers)
                upstream = conn.getresponse()
                forward_response(self, upstream)
            finally:
                conn.close()
        except OSError as exc:
            self._send_error_json(502, "cutover_proxy_failed",
                                   f"转发到乙站合并工单失败: {exc}")

    # -- 入口分发 ----------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("HEAD")

    def _dispatch(self, method: str) -> None:
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        query = parse_qs(parts.query)
        try:
            if path == "/health":
                return self._route_health()
            if path == "/" or path == "/index.html":
                return self._send_json({
                    "ok": True, "service": "consultnet-station",
                    "station": self.server.station_id,
                    "station_name": self.server.station_name,
                    "endpoints": ["/health", "/v1/station", "/v1/tickets",
                                  "/v1/merge/jobs"],
                })
            if path.startswith("/admin/"):
                return self._route_admin(method, path, query)
            if path.startswith("/v1/"):
                # 接管后：甲站的全部客户 API 透明使用乙站合并工单。
                if self.server.cutover.mode == "proxy":
                    return self._proxy_to_cutover(method)
                return self._route_v1(method, path, query)
            return self._send_error_json(404, "not_found", f"未知路径: {path}")
        except ViewReleased as exc:
            self._send_error_json(410, "view_released", str(exc))
        except (ViewNotFound, TicketNotFound, AttachmentNotFound, KeyError) as exc:
            self._send_error_json(404, "not_found", str(exc))
        except BatchValidationError as exc:
            self._send_error_json(400, "bad_request", str(exc))
        except ValueError as exc:
            self._send_error_json(400, "bad_request", str(exc))
        except RuntimeError as exc:
            self._send_error_json(409, "conflict", str(exc))
        except FileNotFoundError as exc:
            self._send_error_json(404, "not_found", str(exc))
        except HttpError as exc:
            self._send_error_json(exc.status or 502, "upstream_error", str(exc),
                                  {"upstream_body": exc.body})
        except Exception as exc:  # noqa: BLE001 - 边界统一 JSON 错误
            self.server.log_exception(f"{method} {path}", exc)
            self._send_error_json(500, "internal_error",
                                  f"{type(exc).__name__}: {exc}")

    # -- 健康/状态 ---------------------------------------------------------

    def _route_health(self) -> None:
        self._send_json({
            "ok": True,
            "service": "consultnet-station",
            "station_id": self.server.station_id,
            "station_name": self.server.station_name,
            "mode": self.server.cutover.mode,
            "cutover": self.server.cutover.as_dict(),
            "time": now_iso(),
            "pid": os.getpid(),
        })

    def _route_admin(self, method: str, path: str, query: Dict[str, list]) -> None:
        if path == "/admin/status" and method == "GET":
            self._send_json({
                "ok": True,
                "station_id": self.server.station_id,
                "cutover": self.server.cutover.as_dict(),
                "journal_len": len(self.server.journal.entries()),
                "merge_jobs": len(self.server.store.list_jobs()),
                "root": self.server.config["root"],
            })
            return
        if path == "/admin/snapshot" and method == "GET":
            ticket = (query.get("ticket") or [self.server.default_ticket or ""])[0]
            if not ticket:
                self._send_error_json(400, "bad_request", "需要 ticket 查询参数")
                return
            with self.server.write_gate:
                entries = self.server.journal.entries()
                directory = [item.as_dict()
                             for item in self.server.lib.list_attachments(ticket)]
            self._send_json({
                "ok": True,
                "station_id": self.server.station_id,
                "ticket": ticket,
                "journal_len": len(entries),
                "entries": entries,
                "directory": directory,
                "time": now_iso(),
            })
            return
        if path == "/admin/cutover" and method == "POST":
            body = self._read_json()
            try:
                expected = int(body.get("expect_journal_len"))
            except (TypeError, ValueError):
                self._send_error_json(400, "bad_request",
                                      "缺少 expect_journal_len")
                return
            target_url = str(body.get("target_url") or "").rstrip("/")
            merged_ticket = str(body.get("merged_ticket") or "")
            merge_id = str(body.get("merge_id") or "")
            if not target_url or not merged_ticket:
                self._send_error_json(400, "bad_request",
                                      "缺少 target_url/merged_ticket")
                return
            with self.server.write_gate:
                entries = self.server.journal.entries()
                current_len = len(entries)
                if current_len != expected:
                    tail = [{"uid": e.get("uid"), "batch_no": e.get("batch_no"),
                             "ts": e.get("ts")} for e in entries[-5:]]
                    self._send_json({
                        "ok": False,
                        "reason": "journal_advanced",
                        "expected_journal_len": expected,
                        "journal_len": current_len,
                        "tail": tail,
                    }, status=409)
                    return
                state = self.server.cutover.save_proxy(
                    target_url=target_url, merged_ticket=merged_ticket,
                    merge_id=merge_id)
            self._send_json({"ok": True, "cutover": state}, status=200)
            return
        self._send_error_json(404, "not_found", f"未知管理路径: {path}")

    # -- 客户 API ----------------------------------------------------------

    def _route_v1(self, method: str, path: str, query: Dict[str, list]) -> None:
        q = lambda key, default=None: (query.get(key) or [default])[0]  # noqa: E731

        if path == "/v1/station" and method == "GET":
            self._send_json({"ok": True, **self.server.config,
                             "cutover": self.server.cutover.as_dict(),
                             "time": now_iso()})
            return

        if path == "/v1/tickets" and method == "GET":
            tickets = []
            for ticket in self.server.lib.tickets():
                try:
                    count = len(self.server.lib.list_attachments(ticket))
                except Exception:  # noqa: BLE001
                    count = -1
                tickets.append({"ticket": ticket, "attachments": count})
            self._send_json({"ok": True, "station": self.server.station_id,
                             "tickets": tickets})
            return

        # /v1/tickets/<ticket>/directory
        m = _match(r"^/v1/tickets/([^/]+)/directory$", path)
        if m and method == "GET":
            ticket = unquote(m.group(1))
            view_id = q("view")
            if view_id:
                items = self.server.lib.list_attachments(ticket, view=view_id)
                payload = {"ok": True, "station": self.server.station_id,
                           "ticket": ticket, "view": view_id,
                           "attachments": [i.as_dict() for i in items]}
            else:
                items = self.server.lib.list_attachments(ticket)
                state = self.server._read_state_safe()
                tstate = (state.get("tickets") or {}).get(ticket) or {}
                payload = {
                    "ok": True, "station": self.server.station_id,
                    "ticket": ticket, "view": None,
                    "seq": state.get("seq"),
                    "rev": tstate.get("rev"),
                    "head_seq": tstate.get("head_seq"),
                    "attachments": [i.as_dict() for i in items],
                    "pending": self.server.pending_items(ticket),
                }
            self._send_json(payload)
            return

        # /v1/tickets/<ticket>/history
        m = _match(r"^/v1/tickets/([^/]+)/history$", path)
        if m and method == "GET":
            ticket = unquote(m.group(1))
            entries = [e for e in self.server.journal.entries()
                       if e.get("ticket") == ticket]
            self._send_json({"ok": True, "station": self.server.station_id,
                             "ticket": ticket, "entries": entries})
            return

        # /v1/tickets/<ticket>/views  (list/create)
        m = _match(r"^/v1/tickets/([^/]+)/views$", path)
        if m:
            ticket = unquote(m.group(1))
            if method == "GET":
                include_released = q("include_released") in ("1", "true", "yes")
                views = self.server.lib.list_views(
                    ticket, include_released=include_released)
                self._send_json({"ok": True, "ticket": ticket,
                                 "views": [v.as_dict() for v in views]})
                return
            if method == "POST":
                body = self._read_json()
                view_id = body.get("view_id") or body.get("id")
                info = self.server.lib.save_view(ticket, view_id=view_id)
                self._send_json({"ok": True, "view": info.as_dict()}, status=201)
                return

        # /v1/views/<vid>
        m = _match(r"^/v1/views/([^/]+)$", path)
        if m and method == "GET":
            vid = unquote(m.group(1))
            info = self.server.lib.get_view(vid)
            self._send_json({"ok": True, "view": info.as_dict()})
            return

        if path == "/v1/views" and method == "GET":
            ticket = q("ticket")
            include_released = q("include_released") in ("1", "true", "yes")
            views = self.server.lib.list_views(ticket,
                                               include_released=include_released)
            self._send_json({"ok": True,
                             "views": [v.as_dict() for v in views]})
            return

        # /v1/blobs/<sha>
        m = _match(r"^/v1/blobs/([0-9a-f]{64})$", path)
        if m and method == "GET":
            sha = m.group(1)
            self._send_blob_file(blob_path(self.server.root, sha), sha256=sha)
            return

        # /v1/tickets/<ticket>/attachments/<name>/bytes  (GET bytes / PUT raw)
        m = _match(r"^/v1/tickets/([^/]+)/attachments/([^/]+)/bytes$", path)
        if m:
            ticket = unquote(m.group(1))
            name = validate_attachment_name(unquote(m.group(2)))
            if method == "GET":
                view_id = q("view")
                info = self.server.lib.get_attachment_info(
                    ticket, name, view=view_id)
                self._send_blob_file(
                    blob_path(self.server.root, info.sha256),
                    sha256=info.sha256, size=info.size, download_name=name)
                return
            if method == "PUT":
                self._handle_raw_put(ticket, name)
                return

        # /v1/tickets/<ticket>/batches
        m = _match(r"^/v1/tickets/([^/]+)/batches$", path)
        if m and method == "POST":
            self._handle_batch(unquote(m.group(1)))
            return

        # ---- 合流作业 API（持久化在乙站存储） ----
        if path == "/v1/merge/jobs":
            if method == "GET":
                self._send_json({"ok": True, "jobs": self.server.store.list_jobs()})
                return
            if method == "POST":
                body = self._read_json()
                job = start_job(self.server, body)
                self._send_json({"ok": True, "job": job}, status=201)
                return

        m = _match(r"^/v1/merge/jobs/([^/]+)/events$", path)
        if m and method == "GET":
            jid = unquote(m.group(1))
            self._send_json({"ok": True, "job_id": jid,
                             "events": self.server.store.events(jid)})
            return

        m = _match(r"^/v1/merge/jobs/([^/]+)$", path)
        if m and method == "GET":
            job = self.server.store.load(unquote(m.group(1)))
            self._send_json({"ok": True, "job": job})
            return

        m = _match(r"^/v1/merge/jobs/([^/]+)/resolve$", path)
        if m and method == "POST":
            self._handle_resolve(unquote(m.group(1)))
            return

        m = _match(
            r"^/v1/merge/jobs/([^/]+)/items/([^/]+)/side/([ab])/bytes$", path)
        if m and method == "GET":
            self._handle_side_bytes(unquote(m.group(1)), unquote(m.group(2)),
                                    m.group(3))
            return

        m = _match(
            r"^/v1/merge/jobs/([^/]+)/items/([^/]+)/side/([ab])$", path)
        if m and method == "GET":
            jid, name, side = unquote(m.group(1)), unquote(m.group(2)), m.group(3)
            job = self.server.store.load(jid)
            item = next((it for it in job.get("items", [])
                         if it["name"] == name), None)
            if item is None:
                raise KeyError(name)
            self._send_json({"ok": True, "job_id": jid, "name": name,
                             "side": side, **item["sides"][side]})
            return

        self._send_error_json(404, "not_found", f"未实现的 v1 路由: {path}")

    # -- 批次提交 ----------------------------------------------------------

    def _idempotency_key(self, body: Dict[str, Any], batch_no: Any) -> Optional[str]:
        key = self.headers.get("Idempotency-Key") or self.headers.get(
            "X-Idempotency-Key") or body.get("idempotency_key") or body.get("idem")
        if key:
            return str(key)
        if batch_no:
            return f"{self.server.station_id}:{body.get('_ticket')}:batch-no:{batch_no}"
        return None

    def _handle_batch(self, ticket: str) -> None:
        raw = self._read_raw()
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError) as exc:
            raise BatchValidationError(f"批次请求体不是合法 JSON: {exc}")
        if not isinstance(body, dict):
            raise BatchValidationError("批次请求体必须是 JSON 对象")
        body["_ticket"] = ticket
        batch_no = body.get("batch_no") or body.get("batch_number") or body.get("no")
        key = self._idempotency_key(body, batch_no)

        if key and key in self.server.idem:
            cached = self.server.idem[key]
            self._send_json({**cached, "replayed": True})
            return

        ops_raw = body.get("ops") or body.get("operations") or body.get("batch")
        if not isinstance(ops_raw, list) or not ops_raw:
            raise BatchValidationError("批次必须包含非空 ops 列表")

        ops = []
        for op_raw in ops_raw:
            if not isinstance(op_raw, dict):
                raise BatchValidationError("每个操作必须是对象")
            kind = str(op_raw.get("op", op_raw.get("action", "put"))).strip().lower()
            name = validate_attachment_name(
                op_raw.get("name", op_raw.get("attachment", op_raw.get("filename"))))
            aliases_put = {"put", "add", "register", "upload", "write", "replace",
                           "set", "store", "登记", "替换"}
            aliases_remove = {"remove", "delete", "drop", "rm", "unregister",
                              "erase", "撤下", "删除"}
            if kind in aliases_remove:
                ops.append(Remove(name))
            elif kind in aliases_put:
                b64 = (op_raw.get("content_b64") or op_raw.get("content_base64")
                       or op_raw.get("data_b64") or op_raw.get("payload_b64"))
                if b64 is None:
                    # 允许 content 直接是 UTF-8 文本（小原件调试用）。
                    if "content" in op_raw and isinstance(op_raw["content"], str):
                        data = op_raw["content"].encode("utf-8")
                    elif "data" in op_raw and isinstance(op_raw["data"], str):
                        data = op_raw["data"].encode("utf-8")
                    else:
                        raise BatchValidationError(
                            f"put 操作 {name!r} 缺少 content_b64 字节内容")
                else:
                    import base64
                    try:
                        data = base64.b64decode(str(b64), validate=True)
                    except Exception as exc:  # noqa: BLE001
                        raise BatchValidationError(
                            f"操作 {name!r} 的 content_b64 非法: {exc}")
                ops.append(Put(name, data))
            else:
                raise BatchValidationError(f"未知批次操作类型: {kind!r}")

        # 写入门禁：与甲站切换、快照线性化；切换后到达的批次直接代理乙站。
        with self.server.write_gate:
            if self.server.cutover.mode == "proxy":
                proxy_raw = raw
                proxy_headers = {"Content-Type": "application/json; charset=utf-8"}
                if key:
                    proxy_headers["Idempotency-Key"] = key
                self._proxy_raw_after_gate("POST", "/v1/tickets/" + quote(ticket)
                                           + "/batches", proxy_raw, proxy_headers)
                return
            if key and key in self.server.idem:
                cached = self.server.idem[key]
                self._send_json({**cached, "replayed": True})
                return
            result = self.server.lib.commit_batch(ticket, ops)
            response = {
                "ok": True,
                "replayed": False,
                "station": self.server.station_id,
                "ticket": ticket,
                "batch_no": batch_no,
                "idempotency_key": key,
                "seq": result.seq,
                "commit_id": result.commit_id,
                "kind": result.kind,
                "operations": result.operations,
                "put": sorted(result.put),
                "removed": sorted(result.removed),
                "attachments": [a.as_dict() for a in
                                (result.attachments[n] for n in sorted(result.attachments))],
                "time": now_iso(),
            }
            entry = {
                "uid": uuid.uuid4().hex,
                "ts": now_iso(),
                "station": self.server.station_id,
                "type": "batch",
                "ticket": ticket,
                "batch_no": batch_no,
                "idempotency_key": key,
                "seq": result.seq,
                "commit_id": result.commit_id,
                "operations": result.operations,
                "put": sorted(result.put),
                "removed": sorted(result.removed),
                "put_refs": {n: result.attachments[n].as_dict()
                             for n in result.put if n in result.attachments},
                "response": response,
            }
            self.server.journal.append(entry)
            if key:
                self.server.idem[key] = response
        self._send_json(response, status=200)

    def _handle_raw_put(self, ticket: str, name: str) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            raise BatchValidationError("原始 PUT 必须带 Content-Length 字节体")
        key = (self.headers.get("Idempotency-Key")
               or self.headers.get("X-Idempotency-Key"))
        batch_no = self.headers.get("X-Batch-No")
        if not key and batch_no:
            key = f"{self.server.station_id}:{ticket}:raw-batch-no:{batch_no}"
        if key and key in self.server.idem:
            self._send_json({**self.server.idem[key], "replayed": True})
            return

        with self.server.write_gate:
            if self.server.cutover.mode == "proxy":
                raw = self._read_raw()
                headers = {"Content-Type": "application/octet-stream"}
                if key:
                    headers["Idempotency-Key"] = key
                self._proxy_raw_after_gate(
                    "PUT", f"/v1/tickets/{quote(ticket)}/attachments/"
                           f"{quote(name)}/bytes", raw, headers)
                return
            reader = LengthLimitedReader(self.rfile, length)
            result = self.server.lib.put_attachment(ticket, name, reader)
            info = result.attachments.get(name)
            expected_sha = self.headers.get("X-SHA256")
            if expected_sha and info and info.sha256 != expected_sha.lower():
                raise BatchValidationError(
                    f"上传原件 SHA-256 不符: 期望 {expected_sha} 实际 {info.sha256}")
            response = {
                "ok": True, "replayed": False, "station": self.server.station_id,
                "ticket": ticket, "name": name, "batch_no": batch_no,
                "idempotency_key": key, "seq": result.seq,
                "commit_id": result.commit_id,
                "sha256": info.sha256 if info else None,
                "size": info.size if info else length,
                "time": now_iso(),
            }
            entry = {
                "uid": uuid.uuid4().hex, "ts": now_iso(),
                "station": self.server.station_id, "type": "batch",
                "ticket": ticket, "batch_no": batch_no,
                "idempotency_key": key, "seq": result.seq,
                "commit_id": result.commit_id, "operations": 1,
                "put": [name], "removed": [],
                "put_refs": {name: info.as_dict()} if info else {},
                "response": response,
            }
            self.server.journal.append(entry)
            if key:
                self.server.idem[key] = response
        self._send_json(response, status=200)

    def _proxy_raw_after_gate(self, method: str, upstream_path: str,
                              raw: bytes, headers: Dict[str, str]) -> None:
        """已在门禁内判定为 proxy 后，释放语义上的临界区再转发。

        调用方仍持有 ``write_gate``（本方法在 with 块内被调用）；转发是
        阻塞 IO，会短暂串行化本站写入门禁，但接管切换后本站已无本地写，
        且转发目标就是乙站，开销可接受。
        """
        target = self.server.cutover.target_url
        if not target:
            self._send_error_json(500, "cutover_misconfigured", "缺少代理目标")
            return
        url = target.rstrip("/") + upstream_path
        scheme, host, port, path = split_url(url)
        hdrs = dict(headers)
        hdrs["Content-Length"] = str(len(raw))
        for h in ("Accept",):
            v = self.headers.get(h)
            if v:
                hdrs[h] = v
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=300)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=300)
            try:
                conn.request(method, path, body=raw, headers=hdrs)
                upstream = conn.getresponse()
                forward_response(self, upstream)
            finally:
                conn.close()
        except OSError as exc:
            self._send_error_json(502, "cutover_proxy_failed", str(exc))

    # -- 合流裁决/两侧原件 -------------------------------------------------

    def _handle_resolve(self, jid: str) -> None:
        body = self._read_json()
        name = str(body.get("name") or body.get("attachment") or "")
        choice = str(body.get("choice") or body.get("side") or "").lower()
        if not name:
            raise BatchValidationError("缺少待核对附件 name")
        with self.server.write_gate:
            job = self.server.store.load(jid)
            item = resolve_pending_item(
                self.server.root, job["b"]["ticket"], job, name, choice,
                journal=self.server.journal)
            self.server.store.save(job)
        self._send_json({"ok": True, "job_id": jid, "item": item})

    def _handle_side_bytes(self, jid: str, name: str, side: str) -> None:
        job = self.server.store.load(jid)
        item = next((it for it in job.get("items", [])
                     if it["name"] == name), None)
        if item is None:
            raise KeyError(name)
        sd = item["sides"][side]
        if sd["state"] == "removed" or sd.get("ref") is None:
            self._send_json({
                "ok": False, "job_id": jid, "name": name, "side": side,
                "state": "removed",
                "message": f"{side.upper()} 站已撤下该附件，无原件可取回",
            }, status=410)
            return
        ref = sd["ref"]
        self._send_blob_file(
            blob_path(self.server.root, ref["sha256"]),
            sha256=ref["sha256"], size=int(ref["size"]), download_name=name)


def _match(pattern: str, path: str):
    import re
    return re.match(pattern, path)


# 给 StationServer 补一个轻量 state 读取（避免每次都走 ConsultLibrary 句柄）。
def _read_state_safe(self: StationServer) -> Dict[str, Any]:
    from minidump.consult import load_state
    return load_state(self.root)


StationServer._read_state_safe = _read_state_safe  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_server(*, root: str, station_id: str, station_name: str,
                  host: str, port: int, advertise_url: Optional[str],
                  default_ticket: Optional[str],
                  merge_rate_bps: int) -> StationServer:
    if not advertise_url:
        advertise_url = f"http://127.0.0.1:{port}"
    return StationServer(
        (host, port), StationHandler, root=root,
        station_id=station_id.upper(), station_name=station_name,
        advertise_url=advertise_url, default_ticket=default_ticket,
        merge_rate_bps=merge_rate_bps)


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m consultnet.station",
        description="会诊库网络服务（甲站/乙站）：批次、目录、原件取回与合流 API")
    parser.add_argument("--root", default=os.environ.get("CONSULT_LIB_ROOT",
                                                       "/var/lib/consult"))
    parser.add_argument("--station-id", default=os.environ.get("STATION_ID", "A"))
    parser.add_argument("--station-name", default=os.environ.get("STATION_NAME"))
    parser.add_argument("--host", default=os.environ.get("STATION_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("STATION_PORT", "8080")))
    parser.add_argument("--advertise-url",
                        default=os.environ.get("STATION_ADVERTISE_URL"))
    parser.add_argument("--ticket", default=os.environ.get(
        "CONSULT_DEFAULT_TICKET", DEFAULT_TICKET))
    parser.add_argument("--rate-bps", type=int, default=int(os.environ.get(
        "MERGE_RATE_BYTES_PER_SEC", str(DEFAULT_RATE_BYTES_PER_SEC))))
    args = parser.parse_args(argv)

    station_name = args.station_name or ("甲站" if args.station_id.upper() == "A"
                                         else "乙站")
    server = build_server(
        root=args.root, station_id=args.station_id, station_name=station_name,
        host=args.host, port=args.port, advertise_url=args.advertise_url,
        default_ticket=args.ticket, merge_rate_bps=args.rate_bps)
    print(json.dumps({
        "event": "consultnet-station-start",
        "station_id": server.station_id, "station_name": station_name,
        "host": args.host, "port": args.port, "root": str(server.root),
        "advertise_url": server.advertise_url,
        "cutover_mode": server.cutover.mode,
        "merge_rate_bps": server.merge_rate_bps,
    }, ensure_ascii=False), flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\n[station] 收到中断，停止服务", file=sys.stderr, flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
