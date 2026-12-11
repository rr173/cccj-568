# -*- coding: utf-8 -*-
"""在线合流入口（值班员 Web 控制台 + 编排网关）。

控制台本身**不持有**合流结果：它聚合甲/乙两站的工单与起始视图、生成
三方对照预览，并把作业创建/裁决/两侧原件取回转发到乙站的合流 API。
所有合流产物都持久化在乙站存储中，因此控制台重启或甲站下线都不影响
乙站提供合并工单与待核对两侧结果。

运行::

    python -m consultnet.console --host 0.0.0.0 --port 8088 \\
        --a-url http://station-a:8080 --b-url http://station-b:8080
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

from . import DEFAULT_RATE_BYTES_PER_SEC
from .jsonio import HttpError, forward_response, get_json, json_request, split_url
from .merge_engine import build_plan

WEB_INDEX = Path(__file__).resolve().parent / "web" / "index.html"


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple, handler: type, *,
                 a_url: str, b_url: str, default_rate_bps: int):
        super().__init__(address, handler)
        self.a_url = a_url.rstrip("/")
        self.b_url = b_url.rstrip("/")
        self.default_rate_bps = int(default_rate_bps)


class ConsoleHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ConsoleServer
    server_version = "ConsultNetConsole/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("CONSULTNET_ACCESS_LOG"):
            sys.stderr.write(f"[console] {fmt % args}\n")
            sys.stderr.flush()

    # -- helpers -----------------------------------------------------------

    def _json(self, obj: Any, status: int = 200,
              headers: Optional[Dict[str, str]] = None) -> None:
        payload = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        for k, v in (headers or {}).items():
            self.send_header(k, str(v))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except BrokenPipeError:
            pass
        self.close_connection = True

    def _error(self, status: int, code: str, message: str,
               extra: Optional[Dict[str, Any]] = None) -> None:
        body = {"ok": False, "error": {"code": code, "message": message,
                                        "status": status}}
        if extra:
            body.update(extra)
        self._json(body, status)

    def _raw_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _proxy(self, base_url: str, method: str, path_with_query: str,
               raw: Optional[bytes] = None,
               headers: Optional[Dict[str, str]] = None) -> None:
        url = base_url.rstrip("/") + path_with_query
        scheme, host, port, path = split_url(url)
        hdrs: Dict[str, str] = {}
        for key in ("Content-Type", "Accept", "Idempotency-Key"):
            value = self.headers.get(key)
            if value:
                hdrs[key] = value
        if headers:
            hdrs.update(headers)
        if raw is not None:
            hdrs["Content-Length"] = str(len(raw))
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
            self._error(502, "upstream_unreachable", f"无法连接 {base_url}: {exc}")

    # -- routing -----------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._route("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._route("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._route("PUT")

    def _route(self, method: str) -> None:
        parts = urlsplit(self.path)
        path = parts.path
        try:
            if path in ("/", "/index.html"):
                return self._serve_index()
            if path in ("/health", "/api/health"):
                return self._json({"ok": True, "service": "consultnet-console",
                                   "station": "CONSOLE",
                                   "a_url": self.server.a_url,
                                   "b_url": self.server.b_url,
                                   "default_rate_bps": self.server.default_rate_bps})
            if path == "/api/stations" and method == "GET":
                return self._stations()
            if path == "/api/merge/plan" and method == "POST":
                return self._plan()
            if path == "/api/merge/jobs" and method == "POST":
                return self._create_job()
            if path.startswith("/api/merge/jobs/"):
                return self._merge_job_routes(method, path)
            if path.startswith("/api/up/"):
                return self._generic_upstream(method, path)
            return self._error(404, "not_found", f"未知入口路径: {path}")
        except HttpError as exc:
            self._error(exc.status or 502, "upstream_error", str(exc),
                        {"upstream_body": exc.body})
        except Exception as exc:  # noqa: BLE001
            import traceback
            traceback.print_exc(file=sys.stderr)
            self._error(500, "internal_error", f"{type(exc).__name__}: {exc}")

    def _serve_index(self) -> None:
        if not WEB_INDEX.is_file():
            self._error(500, "ui_missing", f"控制台页面缺失: {WEB_INDEX}")
            return
        data = WEB_INDEX.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    # -- aggregated station discovery -------------------------------------

    def _station_brief(self, base: str) -> Dict[str, Any]:
        brief: Dict[str, Any] = {"base_url": base, "reachable": False}
        try:
            brief["health"] = get_json(f"{base}/health", timeout=10)
            brief["reachable"] = True
        except Exception as exc:  # noqa: BLE001
            brief["error"] = f"{type(exc).__name__}: {exc}"
            return brief
        try:
            tickets = get_json(f"{base}/v1/tickets", timeout=15)
            brief["tickets"] = tickets.get("tickets", [])
        except Exception as exc:  # noqa: BLE001
            brief["tickets_error"] = str(exc)
            brief["tickets"] = []
        try:
            views = get_json(f"{base}/v1/views?include_released=0", timeout=15)
            brief["views"] = views.get("views", [])
        except Exception as exc:  # noqa: BLE001
            brief["views_error"] = str(exc)
            brief["views"] = []
        return brief

    def _stations(self) -> None:
        self._json({"ok": True,
                    "a": self._station_brief(self.server.a_url),
                    "b": self._station_brief(self.server.b_url)})

    # -- plan preview ------------------------------------------------------

    def _plan(self) -> None:
        try:
            body = json.loads(self._raw_body().decode("utf-8") or "{}")
        except ValueError as exc:
            self._error(400, "bad_request", f"请求体不是合法 JSON: {exc}")
            return
        a_ticket = str(body.get("a_ticket") or "").strip()
        b_ticket = str(body.get("b_ticket") or "").strip()
        a_view = str(body.get("a_view") or "").strip()
        b_view = str(body.get("b_view") or "").strip()
        if not all((a_ticket, b_ticket, a_view, b_view)):
            self._error(400, "bad_request",
                        "必须提供 a_ticket/b_ticket/a_view/b_view")
            return

        a_view_doc = get_json(f"{self.server.a_url}/v1/views/{a_view}", timeout=20)
        b_view_doc = get_json(f"{self.server.b_url}/v1/views/{b_view}", timeout=20)
        a_dir = get_json(
            f"{self.server.a_url}/v1/tickets/{a_ticket}/directory", timeout=20)
        b_dir = get_json(
            f"{self.server.b_url}/v1/tickets/{b_ticket}/directory", timeout=20)

        baseline_a = {it["name"]: {"sha256": it["sha256"], "size": it["size"]}
                      for it in a_view_doc["view"]["attachments"]}
        baseline_b = {it["name"]: {"sha256": it["sha256"], "size": it["size"]}
                      for it in b_view_doc["view"]["attachments"]}
        from .merge_engine import canonical_fingerprint
        match = (canonical_fingerprint(baseline_a)
                 == canonical_fingerprint(baseline_b)
                 and set(baseline_a) == set(baseline_b))
        plan = build_plan(baseline_b, a_dir.get("attachments", []),
                          b_dir.get("attachments", []))
        self._json({
            "ok": True,
            "baseline_match": match,
            "baseline": baseline_b,
            "a_view_ticket": a_view_doc["view"].get("ticket"),
            "b_view_ticket": b_view_doc["view"].get("ticket"),
            "plan": plan,
        })

    # -- job orchestration forwarding -------------------------------------

    def _create_job(self) -> None:
        raw = self._raw_body()
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except ValueError as exc:
            self._error(400, "bad_request", str(exc))
            return
        body.setdefault("a_url", self.server.a_url)
        body.setdefault("rate_bps", self.server.default_rate_bps)
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        status, data, _h = json_request(
            "POST", f"{self.server.b_url}/v1/merge/jobs", payload=body,
            timeout=30)
        self._json(data, status=status)

    def _merge_job_routes(self, method: str, path: str) -> None:
        # /api/merge/jobs/<jid>[/resolve] 或 .../items/<name>/side/<a|b>[/bytes]
        rest = path[len("/api/merge/jobs"):]
        if rest.endswith("/resolve") and method == "POST":
            jid = rest[1:-len("/resolve")]
            raw = self._raw_body()
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except ValueError as exc:
                return self._error(400, "bad_request", str(exc))
            status, data, _h = json_request(
                "POST", f"{self.server.b_url}/v1/merge/jobs/{jid}/resolve",
                payload=payload, timeout=30)
            return self._json(data, status=status)
        if "/items/" in rest and "/side/" in rest:
            # 两侧原件字节（可能是 .../bytes）——原样透传乙站。
            upstream_path = "/v1/merge/jobs" + rest
            return self._proxy(self.server.b_url, "GET", upstream_path)
        if method == "GET":
            jid = rest.lstrip("/")
            _status, data, _h = json_request(
                "GET", f"{self.server.b_url}/v1/merge/jobs/{jid}", timeout=30)
            return self._json(data)
        self._error(404, "not_found", f"不支持的合流入口路由: {path}")

    def _generic_upstream(self, method: str, path: str) -> None:
        # /api/up/<a|b>/<original /v1/... path?query>
        rest = path[len("/api/up/"):]
        sid, _, upstream_path = rest.partition("/")
        base = self.server.a_url if sid.lower() == "a" else (
            self.server.b_url if sid.lower() == "b" else None)
        if base is None:
            return self._error(400, "bad_station", f"未知站点: {sid}")
        raw = self._raw_body() if method in ("POST", "PUT") else None
        if not upstream_path.startswith("/"):
            upstream_path = "/" + upstream_path
        self._proxy(base, method, upstream_path + ("?" + urlsplit(self.path).query
                                                  if urlsplit(self.path).query else ""),
                    raw)


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m consultnet.console",
        description="在线合流入口：值班员 Web 控制台与合流编排网关")
    parser.add_argument("--host", default=os.environ.get("CONSOLE_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("CONSOLE_PORT", "8088")))
    parser.add_argument("--a-url", default=os.environ.get(
        "STATION_A_URL", "http://127.0.0.1:18081"))
    parser.add_argument("--b-url", default=os.environ.get(
        "STATION_B_URL", "http://127.0.0.1:18082"))
    parser.add_argument("--rate-bps", type=int, default=int(os.environ.get(
        "MERGE_RATE_BYTES_PER_SEC", str(DEFAULT_RATE_BYTES_PER_SEC))))
    args = parser.parse_args(argv)

    server = ConsoleServer((args.host, args.port), ConsoleHandler,
                            a_url=args.a_url, b_url=args.b_url,
                            default_rate_bps=args.rate_bps)
    print(json.dumps({"event": "consultnet-console-start",
                      "host": args.host, "port": args.port,
                      "a_url": args.a_url, "b_url": args.b_url,
                      "rate_bps": args.rate_bps,
                      "ui": f"http://127.0.0.1:{args.port}/"},
                     ensure_ascii=False), flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\n[console] 停止", file=sys.stderr, flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
