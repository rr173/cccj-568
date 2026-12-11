#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""consultnet 合流层的快速测试（标准库 unittest，无需 pytest）。

运行::

    python3 tests/test_merge.py

覆盖：
* 三方对照分类的全部规则分支（含双方改成相同字节、同名编号碰撞的台账）；
* 令牌桶限速器的实际节奏；
* 幂等批次重放只生效一次；
* 甲/乙两个真实 HTTP 站点 + 合流作业的小拓扑端到端：
  冲突项待核对 -> 裁决采用乙侧（撤下）-> 甲站代理接管 -> 甲下线后乙独立服务。

完整 24 MiB / 2 MiB/s 的题面验收见 ``tests/merge_harness.py acceptance``。
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict

TESTS_DIR = Path(__file__).resolve().parent
WORKSPACE = TESTS_DIR.parents[0]
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from consultnet.console import ConsoleServer, ConsoleHandler  # noqa: E402
from consultnet.jsonio import HttpError, get_json, post_json, stream_get  # noqa: E402
from consultnet.merge_engine import build_plan, decide_item  # noqa: E402
from consultnet.ratelimit import RateLimiter, ThrottledReader  # noqa: E402
from consultnet.station import StationServer, StationHandler  # noqa: E402

TICKET = "WO-TEST-MERGE"
VIEW = "V-BASE"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def free_port() -> int:
    import socket
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class ClassificationTests(unittest.TestCase):
    R1 = {"sha256": "a" * 64, "size": 10}
    R2 = {"sha256": "b" * 64, "size": 10}
    R3 = {"sha256": "c" * 64, "size": 10}

    def test_rules(self) -> None:
        # 两侧都没有 -> 一致采用（撤下/缺失）
        d = decide_item("x", None, None, None)
        self.assertEqual(d.classification, "consensus")
        self.assertIsNone(d.final)

        # 同名原件字节相同 -> 一致
        d = decide_item("x", self.R1, self.R1, self.R1)
        self.assertEqual(d.classification, "consensus")
        self.assertEqual(d.final["sha256"], "a" * 64)

        # 共同清单有，甲更换、乙不变 -> 采用甲
        d = decide_item("server.dmp", self.R1, self.R2, self.R1)
        self.assertEqual(d.classification, "adopt_a")
        self.assertEqual(d.final["sha256"], "b" * 64)
        self.assertFalse(d.pending)

        # 共同清单有，乙撤下、甲不变 -> 采用乙（撤下）
        d = decide_item("server.dmp", self.R1, self.R1, None)
        self.assertEqual(d.classification, "adopt_b")
        self.assertIsNone(d.final)

        # 共同清单无（新名字），仅甲登记 -> 采用甲
        d = decide_item("new-a.bin", None, self.R2, None)
        self.assertEqual(d.classification, "adopt_a")

        # 共同清单无，仅乙登记 -> 采用乙
        d = decide_item("new-b.bin", None, None, self.R2)
        self.assertEqual(d.classification, "adopt_b")

        # 双方都偏离共同清单（甲换、乙撤）-> 待核对，不自动采用
        d = decide_item("server.dmp", self.R1, self.R2, None)
        # 注意此例乙为 None：甲相对 base 不同、乙相对 base 也不同（R1->None）
        self.assertEqual(d.classification, "pending")
        self.assertTrue(d.pending)
        self.assertIsNone(d.final)

        # 双方把同一旧件改成两个不同新版 -> 待核对
        d = decide_item("dump.dmp", self.R1, self.R2, self.R3)
        self.assertEqual(d.classification, "pending")

        # 双方改成同一个新字节 -> 视为同一结果，采用
        d = decide_item("dump.dmp", self.R1, self.R2, self.R2)
        self.assertEqual(d.classification, "consensus")
        self.assertEqual(d.final["sha256"], "b" * 64)

    def test_build_plan_union_and_counts(self) -> None:
        baseline = {"shared.dmp": self.R1}
        a_dir = [{"name": "shared.dmp", **self.R1},
                 {"name": "a-only.dmp", **self.R2}]
        b_dir = [{"name": "shared.dmp", **self.R1},
                 {"name": "b-only.dmp", **self.R3}]
        plan = build_plan(baseline, a_dir, b_dir)
        self.assertEqual(plan["counts"]["total"], 3)
        self.assertEqual(plan["counts"]["consensus"], 1)
        self.assertEqual(plan["counts"]["adopt_a"], 1)
        self.assertEqual(plan["counts"]["adopt_b"], 1)


class RateLimiterTests(unittest.TestCase):
    def test_pacing(self) -> None:
        limiter = RateLimiter(1 * 1024 * 1024)  # 1 MiB/s
        data = bytes((i * 13 + 7) & 0xFF for i in range(1 << 20))
        reader = ThrottledReader(io.BytesIO(data), limiter, chunk_size=64 * 1024)
        start = time.monotonic()
        out = b""
        while True:
            block = reader.read(1 << 20)
            if not block:
                break
            out += block
        elapsed = time.monotonic() - start
        self.assertEqual(out, data)
        self.assertEqual(limiter.paced_bytes, len(data))
        # 突发桶 128 KiB，其余按 1 MiB/s 限速 -> 至少约 0.85s
        self.assertGreaterEqual(elapsed, 0.7)


class EndToEndMergeTests(unittest.TestCase):
    servers: Dict[str, Any] = {}
    threads: Dict[str, threading.Thread] = {}
    roots: Dict[str, Path] = {}
    ports: Dict[str, int] = {}
    urls: Dict[str, str] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="consultnet-test-"))
        cls.roots["a"] = cls.tmp / "a-lib"
        cls.roots["b"] = cls.tmp / "b-lib"
        cls.roots["c"] = cls.tmp / "console"
        cls.roots["a"].mkdir()
        cls.roots["b"].mkdir()
        cls.ports = {"a": free_port(), "b": free_port(), "c": free_port()}
        cls.urls = {"a": f"http://127.0.0.1:{cls.ports['a']}",
                    "b": f"http://127.0.0.1:{cls.ports['b']}",
                    "c": f"http://127.0.0.1:{cls.ports['c']}"}
        cls.servers["a"] = StationServer(
            ("127.0.0.1", cls.ports["a"]), StationHandler,
            root=str(cls.roots["a"]), station_id="A", station_name="甲站",
            advertise_url=cls.urls["a"], default_ticket=TICKET,
            merge_rate_bps=2 * 1024 * 1024)
        cls.servers["b"] = StationServer(
            ("127.0.0.1", cls.ports["b"]), StationHandler,
            root=str(cls.roots["b"]), station_id="B", station_name="乙站",
            advertise_url=cls.urls["b"], default_ticket=TICKET,
            merge_rate_bps=2 * 1024 * 1024)
        cls.servers["c"] = ConsoleServer(
            ("127.0.0.1", cls.ports["c"]), ConsoleHandler,
            a_url=cls.urls["a"], b_url=cls.urls["b"],
            default_rate_bps=2 * 1024 * 1024)
        for key in ("a", "b", "c"):
            th = threading.Thread(target=cls.servers[key].serve_forever,
                                  daemon=True)
            th.start()
            cls.threads[key] = th
        for url in cls.urls.values():
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    if get_json(f"{url}/health", timeout=2).get("ok"):
                        break
                except Exception:
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"server not up: {url}")

        # 共同起始视图
        cls.old_server = b"old-server.dmp-bytes-" + b"O" * 4096
        cls.shared = b"shared-core-" + b"S" * 4096
        ops = [{"op": "put", "name": "server.dmp", "content_b64": b64(cls.old_server)},
               {"op": "put", "name": "shared.dmp", "content_b64": b64(cls.shared)}]
        for key in ("a", "b"):
            post_json(f"{cls.urls[key]}/v1/tickets/{TICKET}/batches",
                      {"batch_no": "BASE", "idempotency_key": f"base-{key}",
                       "ops": ops}, timeout=20)
            post_json(f"{cls.urls[key]}/v1/tickets/{TICKET}/views",
                      {"view_id": VIEW}, timeout=20)

    @classmethod
    def tearDownClass(cls) -> None:
        for key in ("c", "b", "a"):
            try:
                cls.servers[key].shutdown()
                cls.servers[key].server_close()
            except Exception:
                pass

    def _wait_job(self, jid: str, timeout: float = 40) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = get_json(f"{self.urls['b']}/v1/merge/jobs/{jid}", timeout=10)["job"]
            if job["status"] in ("completed", "resolved", "failed"):
                return job
            time.sleep(0.1)
        raise AssertionError("job did not finish")

    def test_01_idempotent_batch_and_colliding_numbers(self) -> None:
        payload = {"batch_no": "DUP-1", "idempotency_key": "idem-dup-1",
                   "ops": [{"op": "put", "name": "idem-file.bin",
                            "content_b64": b64(b"hello-idem")}]}
        st1, r1 = post_json(f"{self.urls['a']}/v1/tickets/{TICKET}/batches",
                            payload, timeout=20)
        st2, r2 = post_json(f"{self.urls['a']}/v1/tickets/{TICKET}/batches",
                            payload, timeout=20)
        self.assertEqual(st1, 200)
        self.assertFalse(r1["replayed"])
        self.assertTrue(r2["replayed"])
        self.assertEqual(r1["seq"], r2["seq"])
        hist = get_json(f"{self.urls['a']}/v1/tickets/{TICKET}/history", timeout=10)["entries"]
        dup_entries = [e for e in hist if e.get("idempotency_key") == "idem-dup-1"]
        self.assertEqual(len(dup_entries), 1)

        # 两站编号都用 00001，但内容是互不相干的不同批次
        post_json(f"{self.urls['a']}/v1/tickets/{TICKET}/batches",
                  {"batch_no": "00001", "idempotency_key": "collide-a",
                   "ops": [{"op": "put", "name": "a-collide.bin",
                            "content_b64": b64(b"A-side")}]}, timeout=20)
        post_json(f"{self.urls['b']}/v1/tickets/{TICKET}/batches",
                  {"batch_no": "00001", "idempotency_key": "collide-b",
                   "ops": [{"op": "put", "name": "b-collide.bin",
                            "content_b64": b64(b"B-side")}]}, timeout=20)

    def test_02_full_merge_pending_resolve_b_and_cutover(self) -> None:
        # 冲突窗口：甲换 server.dmp；乙撤下并登记新附件
        new_a = b"new-a-server-" + b"A" * 8192
        new_b_catalog = b"b-catalog-" + b"B" * 4096
        post_json(f"{self.urls['a']}/v1/tickets/{TICKET}/batches",
                  {"batch_no": "CONF-A", "idempotency_key": "conf-a",
                   "ops": [{"op": "put", "name": "server.dmp",
                            "content_b64": b64(new_a)}]}, timeout=20)
        post_json(f"{self.urls['b']}/v1/tickets/{TICKET}/batches",
                  {"batch_no": "CONF-B", "idempotency_key": "conf-b",
                   "ops": [{"op": "remove", "name": "server.dmp"},
                           {"op": "put", "name": "b-catalog.dmp",
                            "content_b64": b64(new_b_catalog)}]}, timeout=20)
        # 甲独有的 1 MiB 不可压缩感原件
        big = bytes((i * 1103515245 + 12345) & 0xFF for i in range(1 << 20))
        from consultnet.jsonio import put_raw
        st, resp, _h = put_raw(
            f"{self.urls['a']}/v1/tickets/{TICKET}/attachments/a-big.bin/bytes",
            big, headers={"X-SHA256": sha(big), "Idempotency-Key": "a-big"},
            timeout=60)
        self.assertEqual(st, 200, resp)

        # 经控制台生成预览
        plan = post_json(f"{self.urls['c']}/api/merge/plan", {
            "a_ticket": TICKET, "b_ticket": TICKET,
            "a_view": VIEW, "b_view": VIEW}, timeout=30)[1]
        self.assertTrue(plan["baseline_match"])
        classes = {it["name"]: it["classification"] for it in plan["plan"]["items"]}
        self.assertEqual(classes["server.dmp"], "pending")
        self.assertEqual(classes["a-big.bin"], "adopt_a")
        self.assertEqual(classes["b-catalog.dmp"], "adopt_b")

        # 经控制台创建作业（高速率，测试不等待）
        job = post_json(f"{self.urls['c']}/api/merge/jobs", {
            "a_ticket": TICKET, "b_ticket": TICKET,
            "a_view": VIEW, "b_view": VIEW,
            "rate_bps": 200 * 1024 * 1024}, timeout=30)[1]["job"]
        jid = job["id"]
        job = self._wait_job(jid)
        self.assertEqual(job["status"], "completed", job.get("error"))

        items = {it["name"]: it for it in job["items"]}
        cs = items["server.dmp"]
        self.assertTrue(cs["pending"])
        self.assertEqual(cs["a"]["sha256"], sha(new_a))
        self.assertIsNone(cs["b"])

        # 接管后甲入口代理到乙：目录一致且含两侧无关变更
        a_dir = get_json(f"{self.urls['a']}/v1/tickets/{TICKET}/directory", timeout=20)
        b_dir = get_json(f"{self.urls['b']}/v1/tickets/{TICKET}/directory", timeout=20)
        self.assertEqual({x["name"] for x in a_dir["attachments"]},
                         {x["name"] for x in b_dir["attachments"]})
        names = {x["name"] for x in b_dir["attachments"]}
        self.assertIn("a-big.bin", names)
        self.assertIn("b-catalog.dmp", names)
        self.assertIn("a-collide.bin", names)
        self.assertIn("b-collide.bin", names)
        self.assertNotIn("server.dmp", names)
        self.assertTrue(any(p["name"] == "server.dmp" for p in b_dir["pending"]))

        # 甲侧原件可经乙的合流侧端点取回；乙侧 410
        with stream_get(f"{self.urls['b']}/v1/merge/jobs/{jid}/items/"
                       f"server.dmp/side/a/bytes") as (r, _c):
            self.assertEqual(r.read(), new_a)
        with self.assertRaises(HttpError) as cm:
            get_json(f"{self.urls['b']}/v1/merge/jobs/{jid}/items/"
                     f"server.dmp/side/b/bytes", timeout=20)
        self.assertEqual(cm.exception.status, 410)

        # 裁决采用乙侧（撤下）——经控制台
        resolved = post_json(
            f"{self.urls['c']}/api/merge/jobs/{jid}/resolve",
            {"name": "server.dmp", "choice": "b"}, timeout=20)[1]
        self.assertEqual(resolved["item"]["resolution"]["choice"], "b")
        b_dir2 = get_json(f"{self.urls['b']}/v1/tickets/{TICKET}/directory", timeout=20)
        names2 = {x["name"] for x in b_dir2["attachments"]}
        self.assertNotIn("server.dmp", names2)
        # 其他附件保持
        for name in ("shared.dmp", "a-big.bin", "b-catalog.dmp",
                     "a-collide.bin", "b-collide.bin", "idem-file.bin"):
            self.assertIn(name, names2, name)

        # 甲站下线：关闭 A 服务；乙仍提供大原件与作业两侧结果
        self.servers["a"].shutdown()
        self.servers["a"].server_close()
        time.sleep(0.3)
        with self.assertRaises(Exception):
            get_json(f"{self.urls['a']}/health", timeout=3)

        with stream_get(f"{self.urls['b']}/v1/tickets/{TICKET}/attachments/"
                         f"a-big.bin/bytes", timeout=60) as (r, _c):
            h = hashlib.sha256()
            total = 0
            while True:
                block = r.read(1 << 20)
                if not block:
                    break
                h.update(block)
                total += len(block)
        self.assertEqual(total, len(big))
        self.assertEqual(h.hexdigest(), sha(big))

        # 甲下线后乙仍接受新批次
        post_json(f"{self.urls['b']}/v1/tickets/{TICKET}/batches",
                  {"batch_no": "AFTER-A-DOWN", "idempotency_key": "after-down",
                   "ops": [{"op": "put", "name": "after-down.txt",
                            "content_b64": b64(b"alive")}]}, timeout=20)
        with stream_get(f"{self.urls['b']}/v1/tickets/{TICKET}/attachments/"
                        f"after-down.txt/bytes") as (r, _c):
            self.assertEqual(r.read(), b"alive")


if __name__ == "__main__":
    unittest.main(verbosity=2)
