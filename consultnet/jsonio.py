# -*- coding: utf-8 -*-
"""极小的 JSON/流式 HTTP 客户端与服务端转发工具（仅标准库）。

客户端基于 :mod:`http.client`，每个请求使用独立连接（验收客户端每秒数次
请求，localhost/容器网络下足够）。合流数据面用 :func:`stream_get` 拿到
原始响应流，再交给 :mod:`consultnet.ratelimit` 限速读取。
"""

from __future__ import annotations

import http.client
import json as _json
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional, Tuple
from urllib.parse import urlsplit


class HttpError(RuntimeError):
    """服务端返回非 2xx 或传输失败。"""

    def __init__(self, message: str, *, status: int = 0, body: Any = None,
                 url: str = ""):
        super().__init__(message)
        self.status = int(status)
        self.body = body
        self.url = url

    def as_dict(self) -> Dict[str, Any]:
        return {"ok": False, "status": self.status, "error": str(self),
                "body": self.body, "url": self.url}


def split_url(url: str) -> Tuple[str, int, str, str]:
    parts = urlsplit(url)
    scheme = parts.scheme or "http"
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path = path + "?" + parts.query
    return scheme, host, port, path


def _conn_for(url: str, timeout: float) -> Tuple[http.client.HTTPConnection, str]:
    scheme, host, port, path = split_url(url)
    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    return conn, path


def json_request(
    method: str,
    url: str,
    payload: Any = None,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 30.0,
    expect_json: bool = True,
) -> Tuple[int, Any, Dict[str, str]]:
    """发起 JSON 请求，返回 ``(status, json_or_bytes, response_headers)``。

    非 2xx 抛出 :class:`HttpError`，其 ``body`` 尽量解析为 JSON。
    """
    conn, path = _conn_for(url, timeout)
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    body_bytes: Optional[bytes] = None
    if payload is not None:
        body_bytes = _json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json; charset=utf-8"
        hdrs["Content-Length"] = str(len(body_bytes))
    try:
        conn.request(method, path, body=body_bytes, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k: v for k, v in resp.getheaders()}
        status = resp.status
    except OSError as exc:
        conn.close()
        raise HttpError(f"请求 {method} {url} 失败: {exc}", url=url) from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass

    data: Any = raw
    if expect_json:
        try:
            data = _json.loads(raw.decode("utf-8")) if raw else None
        except (ValueError, UnicodeDecodeError):
            data = raw
    if status < 200 or status >= 300:
        detail = data if isinstance(data, (dict, list)) else repr(raw[:300])
        raise HttpError(
            f"{method} {url} -> HTTP {status}: {detail!r}",
            status=status, body=data, url=url,
        )
    return status, data, resp_headers


def get_json(url: str, *, headers: Optional[Dict[str, str]] = None,
             timeout: float = 30.0) -> Any:
    _status, data, _h = json_request("GET", url, headers=headers, timeout=timeout)
    return data


def post_json(url: str, payload: Any, *, headers: Optional[Dict[str, str]] = None,
              timeout: float = 30.0) -> Tuple[int, Any]:
    status, data, _h = json_request("POST", url, payload=payload,
                                     headers=headers, timeout=timeout)
    return status, data


def put_raw(url: str, data: bytes, *, headers: Optional[Dict[str, str]] = None,
            timeout: float = 300.0) -> Tuple[int, Any, Dict[str, str]]:
    """发送原始字节体（用于大原件的流式/整块登记）。"""
    conn, path = _conn_for(url, timeout)
    hdrs = {"Content-Type": "application/octet-stream",
            "Content-Length": str(len(data)), "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    try:
        conn.request("PUT", path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        rh = {k: v for k, v in resp.getheaders()}
        status = resp.status
    except OSError as exc:
        raise HttpError(f"PUT {url} 失败: {exc}", url=url) from exc
    finally:
        conn.close()
    try:
        parsed = _json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, UnicodeDecodeError):
        parsed = raw
    if status >= 300:
        raise HttpError(f"PUT {url} -> HTTP {status}", status=status,
                        body=parsed, url=url)
    return status, parsed, rh


@contextmanager
def stream_get(url: str, *, headers: Optional[Dict[str, str]] = None,
              timeout: float = 120.0) -> Iterator[Tuple[http.client.HTTPResponse,
                                                          http.client.HTTPConnection]]:
    """打开一个原始字节流 GET；调用方按块读取，退出时关闭连接。"""
    conn, path = _conn_for(url, timeout)
    hdrs = {"Accept": "application/octet-stream"}
    if headers:
        hdrs.update(headers)
    try:
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        if resp.status < 200 or resp.status >= 300:
            raw = resp.read()
            try:
                body = _json.loads(raw.decode("utf-8"))
            except Exception:
                body = raw[:500]
            raise HttpError(f"GET {url} -> HTTP {resp.status}",
                            status=resp.status, body=body, url=url)
        yield resp, conn
    finally:
        conn.close()


def forward_response(handler: Any, upstream: http.client.HTTPResponse,
                     *, extra_headers: Optional[Dict[str, str]] = None,
                     chunk_size: int = 1 << 16) -> None:
    """把上游响应（状态/头/体）回写到 :class:`BaseHTTPRequestHandler`。

    始终按 ``Content-Length`` 或读到 EOF 复制；用于甲站接管代理与控制台
    对乙站的透传。
    """
    handler.send_response(upstream.status)
    hop_by_hop = {
        "connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade",
        "content-encoding",
    }
    length: Optional[int] = None
    for key, value in upstream.getheaders():
        lk = key.lower()
        if lk in hop_by_hop:
            continue
        if lk == "content-length":
            try:
                length = int(value)
            except ValueError:
                length = None
        handler.send_header(key, value)
    handler.send_header("Connection", "close")
    if extra_headers:
        for key, value in extra_headers.items():
            handler.send_header(key, value)
    if length is None:
        # 上游未给长度：用分块不可靠（我们声明 HTTP/1.1），改为读完后
        # 无法回头补 Content-Length，因此这里依赖本系统所有响应都带长度。
        handler.send_header("Transfer-Encoding", "chunked")
    handler.end_headers()
    if handler.command != "HEAD":
        while True:
            block = upstream.read(chunk_size)
            if not block:
                break
            handler.wfile.write(block)
            handler.wfile.flush()
    handler.close_connection = True
