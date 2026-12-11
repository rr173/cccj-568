#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""会诊两站在线合流的 canonical 验收 harness（无需 pytest，仅标准库）。

三种用法::

    # 本地全流程：自动拉起甲站/乙站/合流控制台三个进程（各自独立数据目录
    # 与端口，等价于容器的独立持久存储），完整复现题面验收：
    python3 tests/merge_harness.py acceptance --mode local

    # 已用 docker compose 起好服务后：
    python3 tests/merge_harness.py acceptance --mode remote \
        --console-url http://127.0.0.1:18083 \
        --a-url http://127.0.0.1:18081 --b-url http://127.0.0.1:18082 \
        --resolve-side none --report /tmp/merge-report.json
    # 然后 docker compose stop station-a（并卸载其卷/存储），再：
    python3 tests/merge_harness.py verify-after-down --report /tmp/merge-report.json \
        --resolve-side a

    # worker（通常由 acceptance 自动以子进程启动，也可单独运行）：
    python3 tests/merge_harness.py client-loop --base http://127.0.0.1:18081 \
        --station A --duration 40 --out /tmp/client-a.jsonl
    python3 tests/merge_harness.py query-loop  --base http://127.0.0.1:18082 \
        --ticket WO-CONSULT-MERGE-20261211 --duration 40 --out /tmp/query-b.jsonl

默认 acceptance 的数字与题面一致：甲站 24 MiB 不可压缩独有原件、
合流限速 2 MiB/s、客户端每 250 ms 一批（每批新增原件 ≤ 32 KiB）、
请求 3 秒 SLA、冲突项 server.dmp 甲换新版/乙撤下。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

TESTS_DIR = Path(__file__).resolve().parent
WORKSPACE = TESTS_DIR.parents[0]
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from consultnet.jsonio import HttpError, get_json, json_request, post_json, stream_get  # noqa: E402

MI = 1024 * 1024
TICKET = "WO-CONSULT-MERGE-20261211"
BASE_VIEW = "V-BASE-COMMON"
CONFLICT_NAME = "server.dmp"
B_NEW_NAME = "server-catalog-new.dmp"
BIG_NAME = "a-big-unique.dmp"

BASELINE_SERVER_SEED = 0x5E7E0001
BASELINE_SHARED_SEED = 0xC0FE0001
BASELINE_NOTES_SEED = 0x4E07E001
CONFLICT_A_SEED = 0xA5E10001
CONFLICT_B_SEED = 0xBEEF0001
BIG_SEED = 0xB16B1601

SLA_SECONDS = 3.0


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def deterministic(seed: int, size: int) -> bytes:
    return random.Random(seed).randbytes(size)


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_health(url: str, timeout: float = 40.0, proc: Optional[subprocess.Popen] = None,
                log_path: Optional[Path] = None) -> None:
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            tail = ""
            if log_path and log_path.exists():
                tail = log_path.read_text(errors="replace")[-3000:]
            raise RuntimeError(f"服务进程提前退出 rc={proc.returncode}\n{tail}")
        try:
            data = get_json(f"{url}/health", timeout=3)
            if data.get("ok"):
                return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"等待 {url} 健康超时: {last_err}")


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def append_jsonl(path: Path, record: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def fetch_bytes(url: str, timeout: float = 300.0) -> bytes:
    with stream_get(url, timeout=timeout) as (resp, _conn):
        chunks = []
        while True:
            block = resp.read(1 << 20)
            if not block:
                break
            chunks.append(block)
    return b"".join(chunks)


def hash_url(url: str, timeout: float = 600.0) -> Dict[str, Any]:
    digest = hashlib.sha256()
    size = 0
    with stream_get(url, timeout=timeout) as (resp, _conn):
        while True:
            block = resp.read(1 << 20)
            if not block:
                break
            digest.update(block)
            size += len(block)
    return {"sha256": digest.hexdigest(), "size": size}


class Checks:
    def __init__(self) -> None:
        self.failures: List[Dict[str, str]] = []
        self.passed = 0

    def expect(self, condition: bool, name: str, detail: Any = "") -> bool:
        if condition:
            self.passed += 1
            return True
        self.failures.append({"name": name, "detail": str(detail)[:2000]})
        print(f"  [FAIL] {name}: {str(detail)[:500]}", file=sys.stderr, flush=True)
        return False

    def require(self, condition: bool, name: str, detail: Any = "") -> None:
        if not self.expect(condition, name, detail):
            raise AssertionError(f"验收断言失败: {name}: {detail}")


# ---------------------------------------------------------------------------
# Worker: 每 250ms 一批的独立批次客户端
# ---------------------------------------------------------------------------

def worker_client_loop(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + args.duration
    i = 0
    interval = args.interval_ms / 1000.0
    while time.monotonic() < deadline:
        loop_start = time.monotonic()
        size = 8192 + ((i * 4096 + args.seed_base) % (args.max_batch_bytes - 8192 + 1))
        size = min(size, args.max_batch_bytes)
        seed = args.seed_base + i * 7919
        data = random.Random(seed).randbytes(size)
        name = f"{args.station.lower()}-auto-{args.run_id}-{i:05d}.bin"
        batch_no = f"{i + 1:05d}"  # 两站从 00001 起编 -> 编号碰巧相同
        idem = f"{args.station}-{args.run_id}-{i + 1:05d}"
        payload = {
            "batch_no": batch_no,
            "idempotency_key": idem,
            "ops": [{"op": "put", "name": name,
                     "content_b64": base64.b64encode(data).decode("ascii")}],
        }
        t0 = time.time()
        m0 = time.monotonic()
        record: Dict[str, Any] = {
            "ts": t0, "mono_start": m0, "i": i, "batch_no": batch_no,
            "name": name, "size": size, "sha256": sha256_bytes(data),
            "station": args.station, "run_id": args.run_id,
        }
        try:
            status, resp, _h = json_request(
                "POST", f"{args.base}/v1/tickets/{args.ticket}/batches",
                payload=payload, timeout=args.request_timeout)
            record.update({"ok": True, "status": status,
                          "latency_ms": round((time.monotonic() - m0) * 1000, 2),
                          "seq": (resp or {}).get("seq")})
        except HttpError as exc:
            record.update({"ok": False, "status": exc.status,
                           "latency_ms": round((time.monotonic() - m0) * 1000, 2),
                           "error": str(exc)[:500], "body": exc.body})
        except Exception as exc:  # noqa: BLE001
            record.update({"ok": False, "status": 0,
                           "latency_ms": round((time.monotonic() - m0) * 1000, 2),
                           "error": f"{type(exc).__name__}: {exc}"})
        append_jsonl(out, record)
        i += 1
        elapsed = time.monotonic() - loop_start
        sleep_for = interval - elapsed
        if sleep_for > 0:
            time.sleep(sleep_for)
    print(json.dumps({"worker": "client-loop", "station": args.station,
                      "batches": i, "out": str(out)}, ensure_ascii=False))
    return 0


def worker_query_loop(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + args.duration
    interval = args.interval_ms / 1000.0
    iterations = 0
    errors = 0
    while time.monotonic() < deadline:
        loop_start = time.monotonic()
        t0 = time.time()
        record: Dict[str, Any] = {"ts": t0, "i": iterations}
        try:
            data = get_json(
                f"{args.base}/v1/tickets/{args.ticket}/directory",
                timeout=args.request_timeout)
            record.update({"ok": True,
                           "latency_ms": round((time.monotonic() - loop_start) * 1000, 2),
                           "count": len(data.get("attachments", [])),
                           "pending": len(data.get("pending", []))})
        except Exception as exc:  # noqa: BLE001
            errors += 1
            record.update({"ok": False,
                           "latency_ms": round((time.monotonic() - loop_start) * 1000, 2),
                           "error": f"{type(exc).__name__}: {exc}"[:500]})
        append_jsonl(out, record)
        iterations += 1
        sleep_for = interval - (time.monotonic() - loop_start)
        if sleep_for > 0:
            time.sleep(sleep_for)
    print(json.dumps({"worker": "query-loop", "base": args.base,
                      "iterations": iterations, "errors": errors,
                      "out": str(out)}, ensure_ascii=False))
    return 0 if errors == 0 else 1


# ---------------------------------------------------------------------------
# 进程拉起（local 模式）
# ---------------------------------------------------------------------------

def spawn_service(cmd: List[str], log_path: Path, env: Dict[str, str]) -> subprocess.Popen:
    log_fh = open(log_path, "wb")  # noqa: SIM115 - 由父进程在结束时关闭
    proc = subprocess.Popen(cmd, cwd=str(WORKSPACE), env=env,
                             stdout=log_fh, stderr=subprocess.STDOUT)
    proc._log_fh = log_fh  # type: ignore[attr-defined]
    return proc


def start_local_stack(root: Path, port_a: int, port_b: int, port_c: int) -> Dict[str, Any]:
    logs = root / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    a_lib = root / "a-lib"
    b_lib = root / "b-lib"
    a_lib.mkdir(parents=True, exist_ok=True)
    b_lib.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(WORKSPACE) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["CONSULTNET_ACCESS_LOG"] = ""

    a_url = f"http://127.0.0.1:{port_a}"
    b_url = f"http://127.0.0.1:{port_b}"
    c_url = f"http://127.0.0.1:{port_c}"

    procs = {}
    procs["a"] = spawn_service(
        [sys.executable, "-m", "consultnet.station",
         "--root", str(a_lib), "--station-id", "A", "--station-name", "甲站",
         "--host", "127.0.0.1", "--port", str(port_a),
         "--advertise-url", a_url, "--ticket", TICKET,
         "--rate-bps", str(int(2 * MI))],
        logs / "station-a.log", env)
    procs["b"] = spawn_service(
        [sys.executable, "-m", "consultnet.station",
         "--root", str(b_lib), "--station-id", "B", "--station-name", "乙站",
         "--host", "127.0.0.1", "--port", str(port_b),
         "--advertise-url", b_url, "--ticket", TICKET,
         "--rate-bps", str(int(2 * MI))],
        logs / "station-b.log", env)
    procs["c"] = spawn_service(
        [sys.executable, "-m", "consultnet.console",
         "--host", "127.0.0.1", "--port", str(port_c),
         "--a-url", a_url, "--b-url", b_url,
         "--rate-bps", str(int(2 * MI))],
        logs / "console.log", env)

    try:
        wait_health(a_url, proc=procs["a"], log_path=logs / "station-a.log")
        wait_health(b_url, proc=procs["b"], log_path=logs / "station-b.log")
        wait_health(c_url, proc=procs["c"], log_path=logs / "console.log")
    except Exception:
        for proc in procs.values():
            if proc.poll() is None:
                proc.terminate()
        deadline = time.monotonic() + 5
        for proc in procs.values():
            try:
                proc.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
            fh = getattr(proc, "_log_fh", None)
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        raise
    return {"procs": procs, "urls": {"a": a_url, "b": b_url, "c": c_url},
            "roots": {"a": a_lib, "b": b_lib}, "logs": logs}


def terminate_stack(stack: Dict[str, Any], *, stop_a: bool = True) -> None:
    for key, proc in stack["procs"].items():
        if key == "a" and not stop_a:
            continue
        if proc.poll() is None:
            proc.terminate()
    deadline = time.monotonic() + 8
    for key, proc in stack["procs"].items():
        if key == "a" and not stop_a:
            continue
        remaining = max(0.1, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_fh = getattr(proc, "_log_fh", None)
        if log_fh is not None:
            try:
                log_fh.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 场景播种
# ---------------------------------------------------------------------------

def seed_scenario(urls: Dict[str, str], big_mib: int) -> Dict[str, Any]:
    a_url, b_url = urls["a"], urls["b"]
    server_old = deterministic(BASELINE_SERVER_SEED, 128 * 1024)
    shared_core = deterministic(BASELINE_SHARED_SEED, 256 * 1024)
    shared_notes = b"# consultation common manifest\n" + deterministic(
        BASELINE_NOTES_SEED, 4096)

    baseline_ops = [
        {"op": "put", "name": CONFLICT_NAME,
         "content_b64": base64.b64encode(server_old).decode()},
        {"op": "put", "name": "shared-core.dmp",
         "content_b64": base64.b64encode(shared_core).decode()},
        {"op": "put", "name": "shared-notes.txt",
         "content_b64": base64.b64encode(shared_notes).decode()},
    ]
    for base, tag in ((a_url, "A"), (b_url, "B")):
        status, resp = post_json(
            f"{base}/v1/tickets/{TICKET}/batches",
            {"batch_no": "BASE-0001", "idempotency_key": f"seed-{tag}-base",
             "ops": baseline_ops}, timeout=60)
        assert resp["ok"], resp
        status, view = post_json(
            f"{base}/v1/tickets/{TICKET}/views",
            {"view_id": BASE_VIEW}, timeout=30)
        assert view["ok"], view

    big_size = int(big_mib) * MI
    big_bytes = deterministic(BIG_SEED, big_size)
    big_sha = sha256_bytes(big_bytes)
    put_raw = __import__("consultnet.jsonio", fromlist=["put_raw"]).put_raw
    status, resp, _h = put_raw(
        f"{a_url}/v1/tickets/{TICKET}/attachments/{BIG_NAME}/bytes",
        big_bytes, headers={"X-SHA256": big_sha, "X-Batch-No": "BIG-0001",
                            "Idempotency-Key": "seed-a-big-unique"},
        timeout=600)
    assert resp.get("ok"), resp

    server_new = deterministic(CONFLICT_A_SEED, 96 * 1024)
    b_new_catalog = deterministic(CONFLICT_B_SEED, 200 * 1024)
    return {
        "baseline": {
            CONFLICT_NAME: {"sha256": sha256_bytes(server_old),
                            "size": len(server_old)},
            "shared-core.dmp": {"sha256": sha256_bytes(shared_core),
                                "size": len(shared_core)},
            "shared-notes.txt": {"sha256": sha256_bytes(shared_notes),
                                 "size": len(shared_notes)},
        },
        "big": {"name": BIG_NAME, "sha256": big_sha, "size": big_size},
        "conflict_a": {"name": CONFLICT_NAME,
                       "sha256": sha256_bytes(server_new),
                       "size": len(server_new), "bytes": server_new},
        "conflict_b_new": {"name": B_NEW_NAME,
                           "sha256": sha256_bytes(b_new_catalog),
                           "size": len(b_new_catalog), "bytes": b_new_catalog},
    }


def inject_conflict(urls: Dict[str, str], seed: Dict[str, Any]) -> Dict[str, Any]:
    """同一窗口：甲把 server.dmp 换成新版；乙撤下旧 server.dmp 并登记新附件。"""
    a_url, b_url = urls["a"], urls["b"]
    ca = seed["conflict_a"]
    cb = seed["conflict_b_new"]
    t0 = time.monotonic()
    st_a, ra = post_json(
        f"{a_url}/v1/tickets/{TICKET}/batches",
        {"batch_no": "CONFLICT-SERVER-A", "idempotency_key": "window-conflict-a",
         "ops": [{"op": "put", "name": CONFLICT_NAME,
                  "content_b64": base64.b64encode(ca["bytes"]).decode()}]},
        timeout=30)
    st_b, rb = post_json(
        f"{b_url}/v1/tickets/{TICKET}/batches",
        {"batch_no": "CONFLICT-SERVER-B", "idempotency_key": "window-conflict-b",
         "ops": [{"op": "remove", "name": CONFLICT_NAME},
                 {"op": "put", "name": B_NEW_NAME,
                  "content_b64": base64.b64encode(cb["bytes"]).decode()}]},
        timeout=30)
    return {"elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
            "a_status": st_a, "b_status": st_b,
            "a_seq": ra.get("seq"), "b_seq": rb.get("seq"),
            "wall": time.time()}


def start_conflict_injector(urls: Dict[str, str], seed: Dict[str, Any],
                            job_id: str, args: argparse.Namespace):
    """在合流数据面开始复制 24MiB 大原件后，于同一窗口注入冲突变更。

    用作业事件 ``blob-copy-start/<BIG_NAME>`` 做确定性触发，避免“固定等待
    秒数”在快慢不同的机器上与合流完成竞态；事件不可见时用 conflict_delay
    兜底。注入在独立线程进行，主轮询循环不受影响。
    """
    state: Dict[str, Any] = {"info": None, "error": None}

    def watch() -> None:
        began = time.monotonic()
        try:
            triggered = False
            while time.monotonic() - began < min(60.0, args.merge_timeout):
                try:
                    evs = get_json(
                        f"{urls['b']}/v1/merge/jobs/{job_id}/events",
                        timeout=10)["events"]
                    if any(e.get("event") == "blob-copy-start"
                           and e.get("name") == BIG_NAME for e in evs):
                        time.sleep(max(0.0, args.conflict_stagger))
                        state["info"] = inject_conflict(urls, seed)
                        triggered = True
                        return
                    jobx = get_json(f"{urls['b']}/v1/merge/jobs/{job_id}",
                                    timeout=10)["job"]
                    if jobx.get("status") in ("completed", "resolved", "failed"):
                        break
                except Exception:  # noqa: BLE001
                    pass
                time.sleep(0.1)
            if not triggered:
                time.sleep(max(0.0, args.conflict_delay))
                state["info"] = inject_conflict(urls, seed)
        except Exception as exc:  # noqa: BLE001
            state["error"] = f"{type(exc).__name__}: {exc}"

    thread = threading.Thread(target=watch, name="conflict-injector", daemon=True)
    thread.start()
    return thread, state


# ---------------------------------------------------------------------------
# 日志分析与断言
# ---------------------------------------------------------------------------

def analyze_client_logs(paths: Dict[str, Path], merge_start_wall: float,
                        merge_end_wall: float, checks: Checks,
                        report: Dict[str, Any]) -> None:
    stats: Dict[str, Any] = {}
    for station in ("a", "b"):
        records = read_jsonl(paths[f"client_{station}"])
        ok_records = [r for r in records if r.get("ok")]
        bad = [r for r in records if not r.get("ok")]
        latencies = [float(r["latency_ms"]) for r in ok_records
                     if r.get("latency_ms") is not None]
        over_sla = [r for r in ok_records
                    if float(r.get("latency_ms") or 0) > SLA_SECONDS * 1000]
        mid = [r for r in ok_records
               if merge_start_wall - 1.0 <= float(r["ts"]) <= merge_end_wall + 0.5]
        mid_done_before_end = [r for r in ok_records
                               if float(r["ts"]) <= merge_end_wall + 0.5
                               and float(r["ts"]) >= merge_start_wall - 1.0]
        stats[station] = {
            "batches": len(records), "ok": len(ok_records), "failed": len(bad),
            "max_latency_ms": max(latencies) if latencies else None,
            "p95_latency_ms": (sorted(latencies)[int(0.95 * (len(latencies) - 1))]
                               if latencies else None),
            "over_3s": len(over_sla),
            "confirmed_during_merge": len(mid_done_before_end),
            "failures": bad[:10],
        }
        checks.expect(not bad, f"客户端 {station.upper()} 所有批次成功", bad[:3])
        checks.expect(not over_sla, f"客户端 {station.upper()} 批次均在 3s 内",
                      [{"name": r["name"], "latency_ms": r["latency_ms"]}
                       for r in over_sla[:5]])
        checks.expect(len(mid_done_before_end) >= 1,
                      f"合流未完成时 {station.upper()} 确认了新批次",
                      f"window={merge_start_wall:.1f}..{merge_end_wall:.1f} "
                      f"mid={len(mid_done_before_end)}")
    report["client_stats"] = stats

    for station in ("a", "b"):
        qrecords = read_jsonl(paths[f"query_{station}"])
        qok = [r for r in qrecords if r.get("ok")]
        qbad = [r for r in qrecords if not r.get("ok")]
        qlat = [float(r["latency_ms"]) for r in qok if r.get("latency_ms") is not None]
        qover = [r for r in qok if float(r.get("latency_ms") or 0) > SLA_SECONDS * 1000]
        qstats = {"queries": len(qrecords), "ok": len(qok), "failed": len(qbad),
                  "max_latency_ms": max(qlat) if qlat else None,
                  "over_3s": len(qover), "errors": qbad[:5]}
        report.setdefault("query_stats", {})[station] = qstats
        checks.expect(not qbad, f"目录查询客户端 {station.upper()} 全部成功", qbad[:3])
        checks.expect(not qover, f"目录查询 {station.upper()} 均在 3s 内",
                      [{"latency_ms": r["latency_ms"]} for r in qover[:5]])
        checks.expect(len(qok) >= 10, f"目录查询 {station.upper()} 持续进行",
                      len(qok))


def directory_map(base: str, ticket: str) -> Dict[str, Dict[str, Any]]:
    data = get_json(f"{base}/v1/tickets/{quote(ticket)}/directory", timeout=30)
    return {it["name"]: it for it in data.get("attachments", [])}, data


def check_merged_state(urls: Dict[str, str], seed: Dict[str, Any],
                       job: Dict[str, Any], checks: Checks,
                       report: Dict[str, Any], *, through_console: bool,
                       console_url: Optional[str] = None) -> Dict[str, Any]:
    b_url, a_url = urls["b"], urls["a"]
    jid = job["id"]
    items = {it["name"]: it for it in job["items"]}

    # 冲突项判定
    cs = items.get(CONFLICT_NAME)
    checks.require(cs is not None, "合流结果包含 server.dmp", list(items))
    checks.expect(cs["classification"] == "pending" and cs["pending"],
                  "server.dmp 双方均偏离共同清单 -> 待核对",
                  cs["classification"] if cs else None)
    checks.expect((cs["a"] or {}).get("sha256") == seed["conflict_a"]["sha256"],
                  "待核对项保留甲站新版结果", (cs.get("a") if cs else None))
    checks.expect(cs["b"] is None and cs["sides"]["b"]["state"] == "removed",
                  "待核对项保留乙站撤下状态", cs.get("sides") if cs else None)

    # 两站客户入口目录一致（甲站此时已代理到乙站合并工单）
    bmap, bdir = directory_map(b_url, TICKET)
    amap, adir = directory_map(a_url, TICKET)
    checks.expect(set(bmap) == set(amap), "接管后甲/乙入口目录同名集合一致",
                  {"only_b": sorted(set(bmap) - set(amap)),
                   "only_a": sorted(set(amap) - set(bmap))})
    for name, info in bmap.items():
        ainfo = amap.get(name)
        if ainfo:
            checks.expect(ainfo["sha256"] == info["sha256"],
                          f"甲代理目录与乙合并目录字节引用一致: {name}")
    checks.expect(CONFLICT_NAME not in bmap, "待核对项不进入合并当前目录")
    checks.expect(any(p["name"] == CONFLICT_NAME for p in bdir.get("pending", [])),
                  "乙站目录的 pending 段标出 server.dmp")
    checks.expect(any(p["name"] == CONFLICT_NAME for p in adir.get("pending", [])),
                  "甲站代理目录的 pending 段标出 server.dmp")

    # 24MiB 独有原件保留
    big = seed["big"]
    checks.expect(BIG_NAME in bmap and bmap[BIG_NAME]["sha256"] == big["sha256"]
                  and bmap[BIG_NAME]["size"] == big["size"],
                  "甲站 24MiB 不可压缩独有原件进入合并目录",
                  bmap.get(BIG_NAME))

    # 乙站登记的新附件与共同清单原有项
    checks.expect(B_NEW_NAME in bmap and bmap[B_NEW_NAME]["sha256"]
                  == seed["conflict_b_new"]["sha256"], "乙站新登记附件被合并保留")
    for name, ref in seed["baseline"].items():
        if name == CONFLICT_NAME:
            continue
        checks.expect(name in bmap and bmap[name]["sha256"] == ref["sha256"],
                      f"共同清单未分歧项保持合并结果: {name}", bmap.get(name))

    # 客户端每一笔成功批次的原件都在合并目录中且字节一致
    for station in ("a", "b"):
        for rec in report["_client_records"][station]:
            if not rec.get("ok"):
                continue
            info = bmap.get(rec["name"])
            checks.expect(info is not None and info["sha256"] == rec["sha256"],
                          f"批次原件已完整并入合并工单: {rec['name']}",
                          {"record_sha": rec["sha256"],
                           "dir": info and info["sha256"]})

    # 抽样经甲站代理取回若干甲侧客户端原件
    a_records = [r for r in report["_client_records"]["a"] if r.get("ok")]
    for rec in a_records[:8] + a_records[-3:]:
        got = hash_url(f"{a_url}/v1/tickets/{quote(TICKET)}/attachments/"
                       f"{quote(rec['name'])}/bytes", timeout=60)
        checks.expect(got["sha256"] == rec["sha256"] and got["size"] == rec["size"],
                      f"经甲站入口（代理）逐字节取回 {rec['name']}")

    # 24MiB 逐字节哈希
    got_big = hash_url(f"{b_url}/v1/tickets/{quote(TICKET)}/attachments/"
                        f"{quote(BIG_NAME)}/bytes", timeout=600)
    checks.expect(got_big == {"sha256": big["sha256"], "size": big["size"]},
                  "乙站逐字节提供 24MiB 保留原件", got_big)

    # 待核对项两侧取回
    a_side_url = f"{b_url}/v1/merge/jobs/{jid}/items/{quote(CONFLICT_NAME)}/side/a/bytes"
    got_a_side = fetch_bytes(a_side_url, timeout=120)
    checks.expect(sha256_bytes(got_a_side) == seed["conflict_a"]["sha256"]
                  and len(got_a_side) == seed["conflict_a"]["size"],
                  "可从乙站取回待核对项甲侧新版原件")
    try:
        json_request("GET",
                     f"{b_url}/v1/merge/jobs/{jid}/items/"
                     f"{quote(CONFLICT_NAME)}/side/b/bytes", timeout=30)
        checks.expect(False, "乙侧撤下应返回 410")
    except HttpError as exc:
        checks.expect(exc.status == 410, "待核对项乙侧显示已撤下 (410)", exc.status)

    if console_url:
        cu = (f"{console_url}/api/merge/jobs/{jid}/items/"
              f"{quote(CONFLICT_NAME)}/side/a/bytes")
        got_console = fetch_bytes(cu, timeout=120)
        checks.expect(sha256_bytes(got_console) == seed["conflict_a"]["sha256"],
                      "经在线合流入口取回待核对项甲侧原件")
        with urllib.request.urlopen(f"{console_url}/", timeout=10) as resp:
            page = resp.read().decode("utf-8", errors="replace")
        checks.expect("在线合流入口" in page and "待核对" in page,
                      "合流入口 Web 页面可访问且含操作界面")

    # 编号碰巧相同的不同批次：两侧台账分别保留
    hist = get_json(f"{b_url}/v1/tickets/{quote(TICKET)}/history", timeout=30)["entries"]
    b_coll = [e for e in hist if e.get("batch_no") == "00001"
              and e.get("station") == "B"]
    a_imp = job.get("imported_a_entries", [])
    a_coll = [e for e in a_imp if e.get("batch_no") == "00001"
              and e.get("station") == "A"]
    checks.expect(len(b_coll) == 1 and b_coll[0].get("put")
                  and str(b_coll[0]["put"][0]).startswith("b-auto-"),
                  "乙站台账保留编号 00001 的乙批次", b_coll[:1])
    checks.expect(len(a_coll) == 1 and a_coll[0].get("put")
                  and str(a_coll[0]["put"][0]).startswith("a-auto-"),
                  "合流导入甲站编号相同的不同批次 00001", a_coll[:1])

    report["merged_directory_before_resolve"] = {
        name: {"sha256": v["sha256"], "size": v["size"]}
        for name, v in sorted(bmap.items())}
    report["job_id"] = jid
    return {"bmap": bmap, "bdir": bdir, "items": items}


def check_rate_evidence(urls: Dict[str, str], job: Dict[str, Any],
                        seed: Dict[str, Any], merge_wall: float,
                        rate_bps: int, checks: Checks,
                        report: Dict[str, Any]) -> None:
    b_url = urls["b"]
    jid = job["id"]
    events = get_json(f"{b_url}/v1/merge/jobs/{jid}/events", timeout=30)["events"]
    report["merge_events"] = events
    big_event = next((e for e in events
                      if e.get("event") == "blob-copy-done"
                      and e.get("name") == BIG_NAME), None)
    checks.require(big_event is not None, "存在 24MiB 原件的限速复制事件", events[-5:])
    size = seed["big"]["size"]
    min_expected = size / rate_bps
    checks.expect(big_event["wire_bytes"] >= size * 0.99,
                  "大原件完整经过合流复制通道", big_event)
    checks.expect(big_event["elapsed_seconds"] >= min_expected * 0.75 - 1.0,
                  f"2MiB/s 限速使 24MiB 复制耗时接近 {min_expected:.1f}s",
                  big_event)
    checks.expect(float(big_event.get("throttle_wait_seconds") or 0)
                  >= min_expected * 0.7 - 1.0,
                  "限速器实际产生等待", big_event)
    checks.expect(merge_wall >= min_expected * 0.6 - 2.0,
                  "合流总时长受 2MiB/s 流量上限塑造",
                  {"merge_wall": round(merge_wall, 2),
                   "minimum_theory": round(min_expected, 2)})
    stats = (job.get("progress") or {}).get("rate_stats") or {}
    report["rate_stats"] = stats
    checks.expect(stats.get("rate_bps") == rate_bps, "作业限速配置为 2 MiB/s", stats)


def post_shutdown_checks(urls: Dict[str, str], seed: Dict[str, Any],
                         job_id: str, checks: Checks, report: Dict[str, Any],
                         resolve_side: str,
                         console_url: Optional[str] = None) -> None:
    """甲站关停并卸下存储后，乙站独立承接新批次并提供全部保留结果。"""
    b_url = urls["b"]
    wait_health(b_url, timeout=15)
    if console_url:
        wait_health(console_url, timeout=15)

    # 乙站仍接受新批次
    new_payload = deterministic(0xD07D0001, 16 * 1024)
    st, resp = post_json(
        f"{b_url}/v1/tickets/{quote(TICKET)}/batches",
        {"batch_no": "POST-A-DOWN-0001", "idempotency_key": "post-a-down-1",
         "ops": [{"op": "put", "name": "after-a-shutdown.bin",
                  "content_b64": base64.b64encode(new_payload).decode()}]},
        timeout=30)
    checks.expect(st == 200 and resp.get("ok"), "甲站下线后乙站接受新批次", resp)
    got = fetch_bytes(
        f"{b_url}/v1/tickets/{quote(TICKET)}/attachments/after-a-shutdown.bin/bytes",
        timeout=60)
    checks.expect(sha256_bytes(got) == sha256_bytes(new_payload),
                  "下线后新批次原件逐字节可取")

    # 24MiB 保留原件仍在
    big = seed["big"]
    got_big = hash_url(f"{b_url}/v1/tickets/{quote(TICKET)}/attachments/"
                       f"{quote(BIG_NAME)}/bytes", timeout=600)
    checks.expect(got_big == {"sha256": big["sha256"], "size": big["size"]},
                  "甲存储卸载后乙站仍逐字节提供 24MiB 保留原件", got_big)

    # 待核对项两侧结果仍可从乙站取得
    a_side = fetch_bytes(
        f"{b_url}/v1/merge/jobs/{job_id}/items/{quote(CONFLICT_NAME)}/side/a/bytes",
        timeout=120)
    checks.expect(sha256_bytes(a_side) == seed["conflict_a"]["sha256"],
                  "甲站下线后仍可取待核对项甲侧结果（已复制进乙存储）")
    try:
        json_request("GET",
                     f"{b_url}/v1/merge/jobs/{job_id}/items/"
                     f"{quote(CONFLICT_NAME)}/side/b/bytes", timeout=30)
        checks.expect(False, "乙侧撤下状态仍为 410")
    except HttpError as exc:
        checks.expect(exc.status == 410, "甲站下线后待核对项乙侧仍显示已撤下")

    if console_url and resolve_side in ("a", "b"):
        try:
            st, resp = post_json(
                f"{console_url}/api/merge/jobs/{job_id}/resolve",
                {"name": CONFLICT_NAME, "choice": resolve_side}, timeout=30)
            checks.expect(st == 200 and resp.get("ok"),
                          f"甲站下线后经合流入口裁决采用 {resolve_side} 侧", resp)
            job = get_json(f"{b_url}/v1/merge/jobs/{job_id}", timeout=30)["job"]
            item = next(it for it in job["items"] if it["name"] == CONFLICT_NAME)
            checks.expect(item.get("resolution", {}).get("choice") == resolve_side,
                          "裁决已持久化到乙站作业记录", item.get("resolution"))

            bmap, _ = directory_map(b_url, TICKET)
            # 裁决前的基线 = 合流完成时目录 + 甲下线后乙站自己接受的新批次。
            before = dict(report.get("merged_directory_before_resolve", {}))
            before["after-a-shutdown.bin"] = {
                "sha256": sha256_bytes(new_payload), "size": len(new_payload)}
            if resolve_side == "a":
                checks.expect(CONFLICT_NAME in bmap
                              and bmap[CONFLICT_NAME]["sha256"]
                              == seed["conflict_a"]["sha256"],
                              "裁决采用甲侧后 server.dmp 为甲新版")
            else:
                checks.expect(CONFLICT_NAME not in bmap,
                              "裁决采用乙侧（撤下）后 server.dmp 不在目录")
            changed = set(bmap) ^ set(before)
            expected_change = {CONFLICT_NAME} if resolve_side == "a" else set()
            checks.expect(changed == expected_change,
                          "裁决只影响 server.dmp，其他附件保持原合并结果",
                          {"changed": sorted(changed), "expected": sorted(expected_change)})
            for name, ref in before.items():
                cur = bmap.get(name)
                checks.expect(cur is not None and cur["sha256"] == ref["sha256"],
                              f"其他附件未被裁决改动: {name}")
            if resolve_side == "a":
                final_bytes = fetch_bytes(
                    f"{b_url}/v1/tickets/{quote(TICKET)}/attachments/"
                    f"{quote(CONFLICT_NAME)}/bytes", timeout=60)
                checks.expect(sha256_bytes(final_bytes) == seed["conflict_a"]["sha256"],
                              "裁决后的 server.dmp 逐字节等于所选甲侧原件")
        except Exception as exc:  # noqa: BLE001 - 记录为断言失败而非中断整轮验收
            checks.expect(False, "下线后裁决与最终目录校验",
                          f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# acceptance 主流程
# ---------------------------------------------------------------------------

def run_acceptance(args: argparse.Namespace) -> int:
    run_id = time.strftime("%m%d%H%M%S") + "-" + os.urandom(3).hex()
    if args.mode == "local":
        root = Path(args.root) if args.root else Path(
            tempfile_mkdtemp(prefix="merge-accept-"))
        root.mkdir(parents=True, exist_ok=True)
        port_a, port_b, port_c = args.port_a, args.port_b, args.port_c
        if args.auto_ports:
            port_a, port_b, port_c = free_port(), free_port(), free_port()
        stack = start_local_stack(root, port_a, port_b, port_c)
        urls = stack["urls"]
        work = root / "work"
    else:
        root = Path(args.root or "/tmp/merge-accept-remote")
        root.mkdir(parents=True, exist_ok=True)
        work = root / "work"
        urls = {"a": args.a_url.rstrip("/"),
                "b": args.b_url.rstrip("/"),
                "c": args.console_url.rstrip("/") if args.console_url else None}
        stack = None
        for name, url in (("a", urls["a"]), ("b", urls["b"])):
            wait_health(url, timeout=30)
        if urls["c"]:
            wait_health(urls["c"], timeout=30)
    work.mkdir(parents=True, exist_ok=True)
    report: Dict[str, Any] = {
        "ok": False, "run_id": run_id, "mode": args.mode,
        "urls": urls, "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "config": {"big_mib": args.big_mib, "rate_mibps": args.rate_mibps,
                   "client_duration": args.client_duration,
                   "client_interval_ms": args.client_interval_ms,
                   "query_interval_ms": args.query_interval_ms,
                   "resolve_side": args.resolve_side},
    }
    checks = Checks()
    client_procs: List[subprocess.Popen] = []
    query_procs: List[subprocess.Popen] = []
    paths: Dict[str, Path] = {}

    try:
        print(f"[accept] 工作目录 {root}", flush=True)
        seed = seed_scenario(urls, args.big_mib)
        report["seed"] = {k: v for k, v in seed.items() if k != "conflict_a"
                          and k != "conflict_b_new"}
        # 保留冲突字节哈希（seed 内 bytes 不写入报告）
        report["conflict_hashes"] = {
            "a": seed["conflict_a"]["sha256"], "a_size": seed["conflict_a"]["size"],
            "b_new": seed["conflict_b_new"]["sha256"],
            "b_removed": True,
        }
        checks.expect(True, "场景播种完成（共同清单视图 + 24MiB 甲独有 + 冲突版本）")

        env = os.environ.copy()
        env["PYTHONPATH"] = str(WORKSPACE) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        client_specs = [("a", urls["a"], args.seed_a), ("b", urls["b"], args.seed_b)]
        for station, base, seed_base in client_specs:
            out = work / f"client-{station}.jsonl"
            paths[f"client_{station}"] = out
            cmd = [sys.executable, str(TESTS_DIR / "merge_harness.py"),
                   "client-loop", "--base", base, "--station", station.upper(),
                   "--ticket", TICKET, "--duration", str(args.client_duration),
                   "--interval-ms", str(args.client_interval_ms),
                   "--run-id", run_id, "--seed-base", str(seed_base),
                   "--max-batch-bytes", "32768", "--out", str(out)]
            fh = open(work / f"client-{station}.log", "wb")
            proc = subprocess.Popen(cmd, cwd=str(WORKSPACE), env=env,
                                    stdout=fh, stderr=subprocess.STDOUT)
            proc._log_fh = fh  # type: ignore[attr-defined]
            client_procs.append(proc)

        for station, base in (("a", urls["a"]), ("b", urls["b"])):
            out = work / f"query-{station}.jsonl"
            paths[f"query_{station}"] = out
            cmd = [sys.executable, str(TESTS_DIR / "merge_harness.py"),
                   "query-loop", "--base", base, "--ticket", TICKET,
                   "--duration", str(args.client_duration + 4),
                   "--interval-ms", str(args.query_interval_ms),
                   "--out", str(out)]
            fh = open(work / f"query-{station}.log", "wb")
            proc = subprocess.Popen(cmd, cwd=str(WORKSPACE), env=env,
                                    stdout=fh, stderr=subprocess.STDOUT)
            proc._log_fh = fh  # type: ignore[attr-defined]
            query_procs.append(proc)

        time.sleep(args.merge_start_delay)

        # 值班员：经在线合流入口生成预览并启动作业
        console_url = urls.get("c")
        plan_payload = {"a_ticket": TICKET, "b_ticket": TICKET,
                       "a_view": BASE_VIEW, "b_view": BASE_VIEW}
        if console_url:
            plan = post_json(f"{console_url}/api/merge/plan", plan_payload, timeout=30)[1]
            checks.expect(plan.get("baseline_match") is True,
                          "入口预览确认两份起始视图内容相同",
                          plan.get("plan", {}).get("baseline_fingerprint"))
        rate_bps = int(round(args.rate_mibps * MI))
        job_payload = dict(plan_payload, rate_bps=rate_bps)
        if console_url:
            jresp = post_json(f"{console_url}/api/merge/jobs", job_payload, timeout=30)[1]
        else:
            jresp = post_json(f"{urls['b']}/v1/merge/jobs",
                              dict(job_payload, a_url=urls["a"]), timeout=30)[1]
        job_id = jresp["job"]["id"]
        report["job_id"] = job_id
        merge_start_wall = time.time()
        merge_start_mono = time.monotonic()
        print(f"[accept] 合流作业 {job_id} 启动，限速 {args.rate_mibps} MiB/s", flush=True)

        # 冲突变更由“大原件限速复制开始”事件确定性触发，保证落在合流窗口内
        injector, inj_state = start_conflict_injector(urls, seed, job_id, args)
        job: Dict[str, Any] = {}
        poll_samples: List[Dict[str, Any]] = []
        deadline = time.monotonic() + args.merge_timeout
        while time.monotonic() < deadline:
            try:
                job = get_json(f"{urls['b']}/v1/merge/jobs/{job_id}", timeout=15)["job"]
            except Exception as exc:  # noqa: BLE001
                print(f"[accept] 轮询作业失败: {exc}", file=sys.stderr)
                time.sleep(0.25)
                continue
            p = job.get("progress") or {}
            poll_samples.append({"wall": time.time(), "mono": time.monotonic(),
                                 "status": job.get("status"), "phase": job.get("phase"),
                                 "throttled_bytes": p.get("throttled_bytes"),
                                 "replicated_bytes": p.get("replicated_bytes"),
                                 "current": p.get("current_name")})
            if job.get("status") in ("completed", "resolved", "failed"):
                break
            time.sleep(0.25)
        injector.join(timeout=30)
        if inj_state.get("info"):
            conflict_info = inj_state["info"]
            report["conflict_injection"] = conflict_info
            checks.expect(conflict_info["a_status"] == 200
                          and conflict_info["b_status"] == 200,
                          "同一窗口完成甲换版/乙撤下+登记", conflict_info)
            print(f"[accept] 冲突窗口注入完成 {conflict_info}", flush=True)
        else:
            checks.expect(False, "冲突窗口注入完成", inj_state.get("error"))
        merge_end_wall = time.time()
        merge_wall = merge_end_wall - merge_start_wall
        report["merge_timing"] = {"start_wall": merge_start_wall,
                                  "end_wall": merge_end_wall,
                                  "wall_seconds": round(merge_wall, 2),
                                  "poll_samples": poll_samples[-40:]}
        checks.require(job.get("status") == "completed",
                       "合流作业完成并完成甲站接管切换",
                       {"status": job.get("status"), "error": job.get("error"),
                        "traceback": job.get("traceback", "")[-1500:]})

        # 等待持续客户端结束
        for proc in client_procs + query_procs:
            try:
                proc.wait(timeout=args.client_duration + 40)
            except subprocess.TimeoutExpired:
                proc.kill()
                checks.expect(False, "客户端 worker 按时结束")
        for proc in client_procs + query_procs:
            fh = getattr(proc, "_log_fh", None)
            if fh:
                fh.close()

        # 分析客户端 SLA 与合流中确认
        report["_client_records"] = {
            "a": read_jsonl(paths["client_a"]),
            "b": read_jsonl(paths["client_b"]),
        }
        analyze_client_logs(paths, merge_start_wall, merge_end_wall, checks, report)

        # 限速证据
        check_rate_evidence(urls, job, seed, merge_wall, rate_bps, checks, report)

        # 合并状态与所有字节/台账断言（甲站仍在，验证代理入口）
        merged = check_merged_state(
            urls, seed, job, checks, report, through_console=bool(console_url),
            console_url=console_url)

        # 甲站关停并卸下存储（local 模式），随后乙站独立承接与裁决
        if args.mode == "local":
            print("[accept] 关闭甲站并模拟卸载其持久存储…", flush=True)
            proc_a = stack["procs"]["a"]
            proc_a.terminate()
            try:
                proc_a.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc_a.kill()
                proc_a.wait(timeout=5)
            fh = getattr(proc_a, "_log_fh", None)
            if fh:
                fh.close()
            a_lib = stack["roots"]["a"]
            a_unmounted = root / "a-lib.unmounted"
            if a_unmounted.exists():
                shutil.rmtree(a_unmounted)
            shutil.move(str(a_lib), str(a_unmounted))
            report["a_storage_unmounted_to"] = str(a_unmounted)
            # 确认甲端口已不可达
            a_down = False
            try:
                get_json(urls["a"] + "/health", timeout=3)
            except Exception:  # noqa: BLE001
                a_down = True
            checks.expect(a_down, "甲站进程已关停且入口不可达")
            post_shutdown_checks(urls, seed, job_id, checks, report,
                                 args.resolve_side, console_url)
        else:
            # remote 模式：甲站仍在；若指定裁决则执行（compose 流程建议 none，
            # 由 verify-after-down 在停甲后裁决）。
            if args.resolve_side in ("a", "b") and console_url:
                st, resp = post_json(
                    f"{console_url}/api/merge/jobs/{job_id}/resolve",
                    {"name": CONFLICT_NAME, "choice": args.resolve_side}, timeout=30)
                checks.expect(st == 200 and resp.get("ok"),
                              f"远程模式裁决采用 {args.resolve_side}", resp)

        report["ok"] = not checks.failures
        report["checks_passed"] = checks.passed
        report["failures"] = checks.failures
        report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        report_path = Path(args.report) if args.report else root / "acceptance-report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        public = {k: v for k, v in report.items() if not k.startswith("_")}
        atomic_json_write(report_path, public)
        print("\n" + "=" * 72)
        print(f"验收断言通过 {checks.passed} 项；失败 {len(checks.failures)} 项")
        print(f"报告: {report_path}")
        if checks.failures:
            for f in checks.failures[:20]:
                print(f"  FAIL {f['name']}: {f['detail'][:300]}")
            return 1
        print("ACCEPTANCE_OK")
        return 0
    except AssertionError as exc:
        report["ok"] = False
        report["fatal"] = str(exc)
        report["checks_passed"] = checks.passed
        report["failures"] = checks.failures
        _write_report(args, report)
        print(f"[accept] 致命断言失败: {exc}", file=sys.stderr)
        traceback.print_exc()
        return 1
    except Exception as exc:  # noqa: BLE001
        report["ok"] = False
        report["fatal"] = f"{type(exc).__name__}: {exc}"
        report["traceback"] = traceback.format_exc()[-4000:]
        report["checks_passed"] = checks.passed
        report["failures"] = checks.failures
        _write_report(args, report)
        print(f"[accept] 异常: {exc}", file=sys.stderr)
        traceback.print_exc()
        return 2
    finally:
        if stack is not None and args.mode == "local" and not args.keep_services:
            # 甲站已在场景内关闭；这里收尾乙站与控制台。
            terminate_stack(stack, stop_a=False)


def tempfile_mkdtemp(prefix: str) -> str:
    import tempfile
    return tempfile.mkdtemp(prefix=prefix)


def atomic_json_write(path: Path, obj: Any) -> None:
    tmp = path.with_name(f".{path.name}.tmp-{os.urandom(3).hex()}")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=False,
                              default=str), encoding="utf-8")
    os.replace(tmp, path)


def _write_report(args: argparse.Namespace, report: Dict[str, Any]) -> None:
    path = Path(args.report) if args.report else Path(args.root or "/tmp") / (
        "acceptance-report.json")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json_write(path, {k: v for k, v in report.items()
                                 if not k.startswith("_")})
        print(f"[accept] 报告已写入 {path}", file=sys.stderr)
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------------------
# verify-after-down（compose 流程：停甲并卸卷后运行）
# ---------------------------------------------------------------------------

def run_verify_after_down(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    urls = {"a": args.a_url or report["urls"]["a"],
            "b": args.b_url or report["urls"]["b"],
            "c": args.console_url or report["urls"].get("c")}
    seed = {
        "big": report["seed"]["big"],
        "conflict_a": {"sha256": report["conflict_hashes"]["a"],
                       "size": report["conflict_hashes"]["a_size"]},
        "conflict_b_new": {"sha256": report["conflict_hashes"]["b_new"]},
    }
    checks = Checks()
    post_shutdown_checks(urls, seed, report["job_id"], checks, report,
                         args.resolve_side, urls.get("c"))
    report["post_down"] = {"ok": not checks.failures,
                           "passed": checks.passed, "failures": checks.failures}
    atomic_json_write(report_path, report)
    print(f"post-shutdown checks passed={checks.passed} failed={len(checks.failures)}")
    return 0 if not checks.failures else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="merge_harness.py",
                                description="会诊两站在线合流验收 harness")
    sub = p.add_subparsers(dest="command", required=True)

    pc = sub.add_parser("client-loop")
    pc.add_argument("--base", required=True)
    pc.add_argument("--station", required=True, choices=["A", "B"])
    pc.add_argument("--ticket", default=TICKET)
    pc.add_argument("--duration", type=float, default=40)
    pc.add_argument("--interval-ms", type=float, default=250)
    pc.add_argument("--run-id", required=True)
    pc.add_argument("--seed-base", type=int, default=0x1000)
    pc.add_argument("--max-batch-bytes", type=int, default=32 * 1024)
    pc.add_argument("--request-timeout", type=float, default=10)
    pc.add_argument("--out", required=True)
    pc.set_defaults(func=worker_client_loop)

    pq = sub.add_parser("query-loop")
    pq.add_argument("--base", required=True)
    pq.add_argument("--ticket", default=TICKET)
    pq.add_argument("--duration", type=float, default=44)
    pq.add_argument("--interval-ms", type=float, default=100)
    pq.add_argument("--request-timeout", type=float, default=10)
    pq.add_argument("--out", required=True)
    pq.set_defaults(func=worker_query_loop)

    pa = sub.add_parser("acceptance")
    pa.add_argument("--mode", choices=["local", "remote"], default="local")
    pa.add_argument("--root", default=None)
    pa.add_argument("--report", default=None)
    pa.add_argument("--a-url", default="http://127.0.0.1:18081")
    pa.add_argument("--b-url", default="http://127.0.0.1:18082")
    pa.add_argument("--console-url", default="http://127.0.0.1:18083")
    pa.add_argument("--port-a", type=int, default=18081)
    pa.add_argument("--port-b", type=int, default=18082)
    pa.add_argument("--port-c", type=int, default=18083)
    pa.add_argument("--auto-ports", action="store_true",
                    help="local 模式自动选择空闲端口（忽略固定端口）")
    pa.add_argument("--big-mib", type=int, default=24)
    pa.add_argument("--rate-mibps", type=float, default=2.0)
    pa.add_argument("--client-duration", type=float, default=40)
    pa.add_argument("--client-interval-ms", type=float, default=250)
    pa.add_argument("--query-interval-ms", type=float, default=100)
    pa.add_argument("--merge-start-delay", type=float, default=2.0)
    pa.add_argument("--conflict-delay", type=float, default=5.0,
                    help="事件触发不可用时的兜底注入延迟（秒）")
    pa.add_argument("--conflict-stagger", type=float, default=0.5,
                    help="检测到大原件复制开始后再等待的秒数")
    pa.add_argument("--merge-timeout", type=float, default=240)
    pa.add_argument("--seed-a", type=int, default=0xA00001)
    pa.add_argument("--seed-b", type=int, default=0xB00001)
    pa.add_argument("--resolve-side", choices=["a", "b", "none"], default="a")
    pa.add_argument("--keep-services", action="store_true")
    pa.set_defaults(func=run_acceptance)

    pv = sub.add_parser("verify-after-down")
    pv.add_argument("--report", required=True)
    pv.add_argument("--a-url", default=None)
    pv.add_argument("--b-url", default=None)
    pv.add_argument("--console-url", default=None)
    pv.add_argument("--resolve-side", choices=["a", "b"], default="a")
    pv.set_defaults(func=run_verify_after_down)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "acceptance":
        if args.resolve_side == "none":
            args.resolve_side = "none"
        else:
            args.resolve_side = args.resolve_side
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
