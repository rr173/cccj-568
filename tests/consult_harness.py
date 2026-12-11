# -*- coding: utf-8 -*-
"""Subprocess workers and the canonical representative scenario for consult.

This module is both:

* a collection of worker entry points (``reader``, ``verify``, ``writer``,
  ``reader-loop``, ``crash-publisher``, ``fault-commit``) launched as
  independent processes by ``tests/test_consult.py``; and
* ``run_representative_scenario`` -- the exact topology from the task brief:
  two ~16 MiB incompressible attachments, initial view retained, one
  attachment replaced and a second view retained, initial view restored and
  the other attachment replaced, several further replacements, second view
  released while the initial view has an independent reader, then one compaction
  in a separate process with the reader still running.

Running it directly prints a JSON evidence report::

    python3 tests/consult_harness.py scenario
    python3 tests/consult_harness.py scenario --root /tmp/my-scenario --size-mib 16
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

TESTS_DIR = Path(__file__).resolve().parent
WORKSPACE = TESTS_DIR.parents[0]
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from minidump.consult import (  # noqa: E402
    ConsultLibrary,
    Put,
    TicketNotFound,
    ViewReleased,
    iter_library_files,
)

MI = 1024 * 1024
DEFAULT_SIZE_MIB = 16
TICKET = "TICKET-2026-1211-CONSULT"
A_NAME = "exception.dmp"
B_NAME = "memory64.dmp"

# Deterministic seeds for the nine distinct ~16 MiB originals.
SEED_A0 = 0xA001
SEED_B0 = 0xB001
SEED_AX1, SEED_AX2, SEED_AX3 = 0xA101, 0xA102, 0xA103
SEED_A1 = 0xA111          # the version pinned by the second view V-000002
SEED_BX1, SEED_BX2 = 0xB201, 0xB202
SEED_B2 = 0xB222          # final other-attachment version in the current view


def payload_for(seed: int, size: int) -> bytes:
    return random.Random(seed).randbytes(size)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_originals(source_dir: Path, size: int) -> Dict[str, Dict[str, Any]]:
    """Materialize the nine source originals outside the library."""
    source_dir.mkdir(parents=True, exist_ok=True)
    plan = [
        ("a0", A_NAME, SEED_A0),
        ("b0", B_NAME, SEED_B0),
        ("ax1", A_NAME, SEED_AX1),
        ("ax2", A_NAME, SEED_AX2),
        ("ax3", A_NAME, SEED_AX3),
        ("a1", A_NAME, SEED_A1),
        ("bx1", B_NAME, SEED_BX1),
        ("bx2", B_NAME, SEED_BX2),
        ("b2", B_NAME, SEED_B2),
    ]
    out: Dict[str, Dict[str, Any]] = {}
    for tag, attachment_name, seed in plan:
        data = payload_for(seed, size)
        path = source_dir / f"{tag}.dmp"
        path.write_bytes(data)
        out[tag] = {
            "tag": tag,
            "name": attachment_name,
            "seed": seed,
            "path": str(path),
            "size": len(data),
            "sha256": sha256_bytes(data),
        }
    return out


def _write_result(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Worker: long-lived reader overlapping compaction
# ---------------------------------------------------------------------------

def worker_reader(args: argparse.Namespace) -> int:
    root = Path(args.root)
    result_path = Path(args.result)
    ready_path = Path(args.ready)
    expected: Dict[str, str] = json.loads(Path(args.expected).read_text())
    ticket = args.ticket
    try:
        lib = ConsultLibrary(root)
        view = lib.get_view(args.view_id)
        ticket = view.ticket
        handles = {name: lib.open_attachment(ticket, name, view=view.id)
                  for name in expected}
        digests = {name: hashlib.sha256() for name in expected}
        sizes = {name: 0 for name in expected}
        _write_result(ready_path, {"ready": True, "pid": os.getpid()})

        deadline = time.monotonic() + args.seconds
        passes = 0
        errors: List[str] = []
        while time.monotonic() < deadline:
            for name, handle in handles.items():
                handle.seek(0)
                h = hashlib.sha256()
                total = 0
                while True:
                    block = handle.read(1 << 20)
                    if not block:
                        break
                    h.update(block)
                    total += len(block)
                digests[name] = h  # last pass digest
                sizes[name] = total
            passes += 1
        for handle in handles.values():
            handle.close()

        mismatches = {
            name: {"expected": expected[name], "actual": digests[name].hexdigest(),
                   "size": sizes[name]}
            for name in expected
            if digests[name].hexdigest() != expected[name]
        }
        _write_result(result_path, {
            "ok": not mismatches and not errors,
            "pid": os.getpid(),
            "view": args.view_id,
            "passes": passes,
            "digests": {n: digests[n].hexdigest() for n in expected},
            "sizes": sizes,
            "mismatches": mismatches,
            "errors": errors,
        })
        return 0 if not mismatches else 1
    except Exception as exc:  # noqa: BLE001 - reported to parent
        _write_result(result_path, {
            "ok": False, "pid": os.getpid(), "error": repr(exc),
            "traceback": traceback.format_exc(),
        })
        return 2


# ---------------------------------------------------------------------------
# Worker: one-shot byte verification of arbitrary view/current checks
# ---------------------------------------------------------------------------

def worker_verify(args: argparse.Namespace) -> int:
    spec = json.loads(Path(args.spec).read_text())
    root = Path(spec.get("root", args.root))
    try:
        lib = ConsultLibrary(root)
        checks = spec["checks"]
        results = []
        ok = True
        for check in checks:
            ticket = check.get("ticket")
            name = check["name"]
            view = check.get("view")
            expected_sha = check["sha256"]
            expected_size = check.get("size")
            data = lib.read_attachment(ticket, name, view=view, verify=False)
            actual_sha = sha256_bytes(data)
            good = actual_sha == expected_sha and (
                expected_size is None or len(data) == expected_size
            )
            ok = ok and good
            results.append({
                "ticket": ticket, "view": view, "name": name,
                "expected_sha256": expected_sha, "actual_sha256": actual_sha,
                "expected_size": expected_size, "actual_size": len(data),
                "ok": good,
            })
        _write_result(Path(args.result), {"ok": ok, "results": results})
        return 0 if ok else 1
    except Exception as exc:  # noqa: BLE001
        _write_result(Path(args.result), {
            "ok": False, "error": repr(exc), "traceback": traceback.format_exc(),
        })
        return 2


# ---------------------------------------------------------------------------
# Worker: concurrent writer (same ticket unique names or fixed replacement)
# ---------------------------------------------------------------------------

def worker_writer(args: argparse.Namespace) -> int:
    root = Path(args.root)
    lib = ConsultLibrary(root)
    for i in range(args.batches):
        if args.unique_names:
            name = f"w{args.wid}-{i:04d}.dmp"
            seed = args.wid * 1_000_003 + i
        else:
            name = "dump.dmp"
            seed = args.wid * 1_000_003 + i
        data = payload_for(seed, args.size)
        lib.commit_batch(args.ticket, [Put(name, data)])
        if args.save_views:
            vid = f"VW-{args.wid}-{i:05d}"
            lib.save_view(args.ticket, view_id=vid)
        if args.sleep_ms:
            time.sleep(args.sleep_ms / 1000.0)
    print(json.dumps({"wid": args.wid, "batches": args.batches, "done": True}))
    return 0


# ---------------------------------------------------------------------------
# Worker: continuously verify a ticket's current snapshot while writes run
# ---------------------------------------------------------------------------

def worker_reader_loop(args: argparse.Namespace) -> int:
    result_path = Path(args.result)
    try:
        lib = ConsultLibrary(Path(args.root))
        deadline = time.monotonic() + args.duration
        iterations = 0
        errors: List[str] = []
        while time.monotonic() < deadline:
            try:
                items = lib.list_attachments(args.ticket)
            except TicketNotFound:
                # Writers may not have committed the ticket yet.
                time.sleep(0.05)
                continue
            for item in items:
                data = lib.read_attachment(args.ticket, item.name, verify=True)
                if len(data) != item.size:
                    raise AssertionError(f"size mismatch {item.name}")
            report = lib.verify()
            if not report.ok:
                errors.extend(report.errors)
                break
            iterations += 1
        _write_result(result_path, {
            "ok": not errors, "iterations": iterations, "errors": errors[:20],
        })
        return 0 if not errors else 1
    except Exception as exc:  # noqa: BLE001
        _write_result(result_path, {
            "ok": False, "iterations": iterations if "iterations" in locals() else 0,
            "error": repr(exc), "traceback": traceback.format_exc(),
        })
        return 2


# ---------------------------------------------------------------------------
# Worker: crash publisher with durable per-confirmation JSONL
# ---------------------------------------------------------------------------

def worker_crash_publisher(args: argparse.Namespace) -> int:
    root = Path(args.root)
    confirm = Path(args.confirm)
    lib = ConsultLibrary(root)
    ticket = f"crash-ticket-{args.seed}"
    confirm.parent.mkdir(parents=True, exist_ok=True)
    for i in range(args.batches):
        data = payload_for(args.seed * 100_003 + i, args.size)
        result = lib.commit_batch(ticket, [Put("dump.dmp", data)])
        vid = f"VCR-{args.seed}-{i:05d}"
        lib.save_view(ticket, view_id=vid)
        record = {
            "i": i, "seq": result.seq, "view": vid,
            "sha256": sha256_bytes(data), "size": len(data),
        }
        with open(confirm, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        if args.sleep_ms:
            time.sleep(args.sleep_ms / 1000.0)
    print(json.dumps({"seed": args.seed, "batches": args.batches, "done": True}))
    return 0


# ---------------------------------------------------------------------------
# Worker: single commit for deterministic fault-point injection
# ---------------------------------------------------------------------------

def worker_fault_commit(args: argparse.Namespace) -> int:
    # Build the handle (which publishes the initial index) *before* arming the
    # fault seam, so the injected crash lands inside the target commit rather
    # than during first initialization.
    lib = ConsultLibrary(Path(args.root))
    os.environ["MINIDUMP_CONSULT_FAULT_POINT"] = args.point
    data = payload_for(0xF00D, args.size)
    result = lib.commit_batch(f"fault-ticket-{args.point}", [Put("fault.dmp", data)])
    print(json.dumps({"seq": result.seq, "sha256": sha256_bytes(data)}))
    return 0


class ScenarioFailure(AssertionError):
    """The representative scenario violated one of the acceptance invariants."""


def _python() -> str:
    return sys.executable


def _env() -> Dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_representative_scenario(
    base_dir: Optional[Path] = None,
    *,
    size_mib: int = DEFAULT_SIZE_MIB,
    log: Any = print,
) -> Dict[str, Any]:
    """Execute the task's representative topology and verify every number.

    The orchestrator (the calling process) performs the batch history through
    the public API; compaction, the overlapping initial-view reader and the
    post-compaction byte verification all run in separate OS processes.
    """
    import tempfile

    own_tmp = base_dir is None
    if base_dir is None:
        base = Path(tempfile.mkdtemp(prefix="consult-scenario-"))
    else:
        base = Path(base_dir)
        base.mkdir(parents=True, exist_ok=True)

    size = int(size_mib) * MI
    sources = base / "sources"
    moved_sources = base / "sources-moved"
    lib_dir = base / "library"
    reader_out = base / "reader-out"
    work = base / "worker"
    for directory in (sources, lib_dir, reader_out, work):
        directory.mkdir(parents=True, exist_ok=True)

    report: Dict[str, Any] = {
        "ok": False,
        "base": str(base),
        "size_bytes": size,
        "size_mib": size_mib,
        "steps": [],
    }

    def step(message: str) -> None:
        log(message)
        report["steps"].append(message)

    originals = write_originals(sources, size)
    step(f"生成 9 份各 {size} 字节（{size_mib} MiB）不可压缩原件，位于库外 {sources}")

    lib = ConsultLibrary(lib_dir)

    # 1) Initial batch + retain the initial view V0.
    lib.commit_batch(TICKET, [
        Put(A_NAME, originals["a0"]["path"]),
        Put(B_NAME, originals["b0"]["path"]),
    ])
    v0 = lib.save_view(TICKET)
    step(f"保留初始视图 {v0.id} = {{ {A_NAME}: a0, {B_NAME}: b0 }}")

    # Registration succeeded -> move the original input files away.
    moved_sources.mkdir(exist_ok=True)
    for tag in ("a0", "b0"):
        src_path = Path(originals[tag]["path"])
        dest = moved_sources / src_path.name
        shutil.move(str(src_path), str(dest))
        originals[tag]["path"] = str(dest)
    moved_check = lib.read_attachment(TICKET, A_NAME, view=v0.id)
    assert sha256_bytes(moved_check) == originals["a0"]["sha256"]
    step("移走首批输入文件后，初始视图仍逐字节可取")

    # 2) Several replacements of attachment A (three intermediate versions).
    for tag in ("ax1", "ax2", "ax3"):
        lib.commit_batch(TICKET, [Put(A_NAME, originals[tag]["path"])])
    step("对第一个附件完成 3 次中间更换（ax1/ax2/ax3）")

    # 3) Replace A once more and retain the second view V1.
    lib.commit_batch(TICKET, [Put(A_NAME, originals["a1"]["path"])])
    v1 = lib.save_view(TICKET)
    step(f"更换第一个附件为 a1 并保留第二视图 {v1.id}")

    # 4) Restore the initial view as current, then replace the OTHER attachment.
    restore_result = lib.restore_view(v0.id)
    assert restore_result.kind == "restore"
    for tag in ("bx1", "bx2"):
        lib.commit_batch(TICKET, [Put(B_NAME, originals[tag]["path"])])
    lib.commit_batch(TICKET, [Put(B_NAME, originals["b2"]["path"])])
    v2 = lib.save_view(TICKET)
    step(f"恢复 {v0.id} 后更换第二个附件（bx1/bx2/b2），最终视图编号 {v2.id}")

    # 5) Release the second view; V0 stays retained with an independent reader.
    lib.release_view(v1.id)
    try:
        lib.get_view(v1.id)
        raise ScenarioFailure("已释放的 V1 仍可打开")
    except ViewReleased:
        step(f"释放第二视图 {v1.id}；释放后打开被拒绝")

    stats_before = lib.stats()
    report["before_compact"] = stats_before.as_dict()
    if stats_before.blob_files != 9:
        raise ScenarioFailure(f"整理前应有 9 个不同 blob，实际 {stats_before.blob_files}")
    if stats_before.blob_logical_bytes != 9 * size:
        raise ScenarioFailure(
            f"整理前 blob 逻辑长度应为 {9 * size}，实际 {stats_before.blob_logical_bytes}"
        )

    live_expected = {
        originals["a0"]["sha256"],
        originals["b0"]["sha256"],
        originals["b2"]["sha256"],
    }
    dead_tags = ["ax1", "ax2", "ax3", "a1", "bx1", "bx2"]
    dead_bytes_expected = len(dead_tags) * size

    # 6) Start an independent reader on V0 that keeps reading through compaction.
    expected_map = {
        A_NAME: originals["a0"]["sha256"],
        B_NAME: originals["b0"]["sha256"],
    }
    expected_file = work / "reader-expected.json"
    expected_file.write_text(json.dumps(expected_map))
    ready_file = work / "reader-ready.json"
    reader_result_file = work / "reader-result.json"
    reader_log = work / "reader.log"
    reader_log_fh = open(reader_log, "wb")  # noqa: SIM115 - kept until wait
    reader_proc = subprocess.Popen(
        [
            _python(), str(TESTS_DIR / "consult_harness.py"), "reader",
            "--root", str(lib_dir),
            "--ticket", TICKET,
            "--view-id", v0.id,
            "--expected", str(expected_file),
            "--ready", str(ready_file),
            "--result", str(reader_result_file),
            "--seconds", "8",
        ],
        cwd=str(WORKSPACE), env=_env(),
        stdout=reader_log_fh, stderr=subprocess.STDOUT,
    )
    deadline = time.monotonic() + 30
    while not ready_file.exists() and time.monotonic() < deadline:
        if reader_proc.poll() is not None:
            raise ScenarioFailure(
                f"读者进程提前退出 rc={reader_proc.returncode}; "
                f"日志: {reader_log.read_text(errors='replace')}"
            )
        time.sleep(0.02)
    if not ready_file.exists():
        raise ScenarioFailure("读者进程未在超时内就绪")
    step("独立读者进程已打开初始视图 V0 并开始持续读取")
    time.sleep(0.5)

    # 7) Compaction in a separate process while the reader is active.
    compact_proc = subprocess.run(
        [_python(), "-m", "minidump.consult", "compact", str(lib_dir), "--json"],
        cwd=str(WORKSPACE), env=_env(), capture_output=True, text=True, timeout=300,
    )
    if compact_proc.returncode != 0:
        raise ScenarioFailure(
            f"独立整理进程失败 rc={compact_proc.returncode}\n"
            f"stdout={compact_proc.stdout}\nstderr={compact_proc.stderr}"
        )
    compact_report = json.loads(compact_proc.stdout)
    report["compact"] = compact_report
    step(
        f"独立整理完成：删除 blob {compact_report['removed_blobs']} 个 / "
        f"{compact_report['removed_blob_bytes']} 字节；"
        f"库逻辑长度 {compact_report['logical_bytes_before']} -> "
        f"{compact_report['logical_bytes_after']}"
    )

    reader_rc = reader_proc.wait(timeout=60)
    reader_log_fh.close()
    reader_result = json.loads(reader_result_file.read_text()) if reader_result_file.exists() else None
    report["reader"] = reader_result
    if reader_rc != 0 or not reader_result or not reader_result.get("ok"):
        raise ScenarioFailure(
            f"整理期间的独立读者读取失败 rc={reader_rc}: {reader_result}\n"
            f"日志: {reader_log.read_text(errors='replace')}"
        )
    if reader_result["passes"] < 2:
        raise ScenarioFailure(f"读者读取轮次过少: {reader_result['passes']}")
    step(f"整理期间读者完成 {reader_result['passes']} 轮完整读取，哈希始终一致")

    # 8) Post-compaction verification in yet another independent process.
    spec = {
        "root": str(lib_dir),
        "checks": [
            {"ticket": TICKET, "view": v0.id, "name": A_NAME,
             "sha256": originals["a0"]["sha256"], "size": size},
            {"ticket": TICKET, "view": v0.id, "name": B_NAME,
             "sha256": originals["b0"]["sha256"], "size": size},
            {"ticket": TICKET, "view": v2.id, "name": A_NAME,
             "sha256": originals["a0"]["sha256"], "size": size},
            {"ticket": TICKET, "view": v2.id, "name": B_NAME,
             "sha256": originals["b2"]["sha256"], "size": size},
            {"ticket": TICKET, "view": None, "name": A_NAME,
             "sha256": originals["a0"]["sha256"], "size": size},
            {"ticket": TICKET, "view": None, "name": B_NAME,
             "sha256": originals["b2"]["sha256"], "size": size},
        ],
    }
    spec_file = work / "verify-spec.json"
    spec_file.write_text(json.dumps(spec))
    verify_result_file = work / "verify-result.json"
    verify_proc = subprocess.run(
        [_python(), str(TESTS_DIR / "consult_harness.py"), "verify",
         "--root", str(lib_dir), "--spec", str(spec_file),
         "--result", str(verify_result_file)],
        cwd=str(WORKSPACE), env=_env(), capture_output=True, text=True, timeout=300,
    )
    verify_result = json.loads(verify_result_file.read_text()) if verify_result_file.exists() else None
    report["verify"] = verify_result
    if verify_proc.returncode != 0 or not verify_result or not verify_result.get("ok"):
        raise ScenarioFailure(
            f"整理后独立校验失败 rc={verify_proc.returncode}: {verify_result}\n"
            f"stderr={verify_proc.stderr}"
        )
    step("整理后独立进程对 V0/V2/当前视图共 6 项逐字节校验全部通过")

    # 9) CLI fetch of V0's first attachment into a reader copy outside the lib.
    fetched = reader_out / "v0-exception.dmp"
    fetch_proc = subprocess.run(
        [_python(), "-m", "minidump.consult", "fetch", str(lib_dir), TICKET,
         A_NAME, str(fetched), "--view", v0.id],
        cwd=str(WORKSPACE), env=_env(), capture_output=True, text=True, timeout=300,
    )
    if fetch_proc.returncode != 0:
        raise ScenarioFailure(f"CLI fetch 失败: {fetch_proc.stderr}")
    fetched_sha = sha256_bytes(fetched.read_bytes())
    if fetched_sha != originals["a0"]["sha256"] or fetched.stat().st_size != size:
        raise ScenarioFailure("CLI 取回副本与原件不一致")
    report["reader_copy"] = {"path": str(fetched), "size": fetched.stat().st_size,
                              "sha256": fetched_sha}
    step(f"读者取出的副本位于库外: {fetched}（{fetched.stat().st_size} 字节，哈希一致）")

    # 10) Final accounting directly from the storage directory.
    lib_after = ConsultLibrary(lib_dir)
    stats_after = lib_after.stats()
    report["after_compact"] = stats_after.as_dict()

    blob_files = [p for p, _s in iter_library_files(lib_dir / "blobs")]
    blob_sizes = {p.name: p.stat().st_size for p in blob_files}
    report["blob_files_final"] = [
        {"sha256": p.name, "size": p.stat().st_size,
         "rel": str(p.relative_to(lib_dir))} for p in sorted(blob_files)
    ]

    limit = 56 * MI
    if stats_after.total_logical_bytes > limit:
        raise ScenarioFailure(
            f"整理后库总逻辑长度 {stats_after.total_logical_bytes} > 56 MiB ({limit})"
        )
    if len(blob_files) != 3:
        raise ScenarioFailure(f"整理后应恰好 3 份不同原件，实际 {len(blob_files)}")
    if set(blob_sizes) != live_expected:
        raise ScenarioFailure(
            f"整理后 blob 集合不符: {set(blob_sizes) ^ live_expected}"
        )
    if sum(blob_sizes.values()) != 3 * size:
        raise ScenarioFailure(
            f"三份原件合计应为 {3 * size}，实际 {sum(blob_sizes.values())}"
        )
    if compact_report["removed_blobs"] < 4:
        raise ScenarioFailure(
            f"应至少回收 4 份无引用原件，实际 {compact_report['removed_blobs']}"
        )
    if compact_report["removed_blob_bytes"] < 4 * size:
        raise ScenarioFailure(
            f"应回收至少 {4 * size} 字节，实际 {compact_report['removed_blob_bytes']}"
        )
    if compact_report["removed_blob_bytes"] < dead_bytes_expected:
        raise ScenarioFailure("回收字节数与已知 6 份死亡原件不符")
    if stats_after.views_active != 2 or stats_after.views_released != 1:
        raise ScenarioFailure(
            f"视图状态不符: active={stats_after.views_active} "
            f"released={stats_after.views_released}"
        )
    integrity = lib_after.verify()
    if not integrity.ok:
        raise ScenarioFailure(f"整理后完整性校验失败: {integrity.errors}")

    report["ok"] = True
    report["assertions"] = {
        "limit_56_mib": limit,
        "total_logical_bytes_after": stats_after.total_logical_bytes,
        "headroom_bytes": limit - stats_after.total_logical_bytes,
        "live_distinct_originals": len(blob_files),
        "live_bytes": sum(blob_sizes.values()),
        "dead_originals_reclaimed": compact_report["removed_blobs"],
        "dead_bytes_reclaimed": compact_report["removed_blob_bytes"],
        "reader_passes_during_compact": reader_result["passes"],
    }
    step(
        f"全部验收断言通过：总逻辑长度 {stats_after.total_logical_bytes} 字节 "
        f"(≤ {limit}，余量 {limit - stats_after.total_logical_bytes})；"
        f"3 份存活原件合计 {sum(blob_sizes.values())}；"
        f"回收 {compact_report['removed_blobs']} 份 / "
        f"{compact_report['removed_blob_bytes']} 字节"
    )
    return report


def run_scenario_cli(args: argparse.Namespace) -> int:
    try:
        report = run_representative_scenario(
            Path(args.root) if args.root else None,
            size_mib=args.size_mib,
            log=lambda message: print(message, file=sys.stderr),
        )
    except ScenarioFailure as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2),
              file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="consult_harness.py")
    sub = p.add_subparsers(dest="mode", required=True)

    pr = sub.add_parser("reader")
    pr.add_argument("--root", required=True)
    pr.add_argument("--ticket", required=True)
    pr.add_argument("--view-id", required=True)
    pr.add_argument("--expected", required=True, help="JSON file: name -> sha256")
    pr.add_argument("--ready", required=True)
    pr.add_argument("--result", required=True)
    pr.add_argument("--seconds", type=float, default=8.0)
    pr.set_defaults(func=worker_reader)

    pv = sub.add_parser("verify")
    pv.add_argument("--root", required=True)
    pv.add_argument("--spec", required=True)
    pv.add_argument("--result", required=True)
    pv.set_defaults(func=worker_verify)

    pw = sub.add_parser("writer")
    pw.add_argument("--root", required=True)
    pw.add_argument("--wid", type=int, required=True)
    pw.add_argument("--ticket", required=True)
    pw.add_argument("--batches", type=int, default=20)
    pw.add_argument("--size", type=int, default=64 * 1024)
    pw.add_argument("--unique-names", action="store_true")
    pw.add_argument("--save-views", action="store_true")
    pw.add_argument("--sleep-ms", type=float, default=0.0)
    pw.set_defaults(func=worker_writer)

    pl = sub.add_parser("reader-loop")
    pl.add_argument("--root", required=True)
    pl.add_argument("--ticket", required=True)
    pl.add_argument("--duration", type=float, default=5.0)
    pl.add_argument("--result", required=True)
    pl.set_defaults(func=worker_reader_loop)

    pc = sub.add_parser("crash-publisher")
    pc.add_argument("--root", required=True)
    pc.add_argument("--seed", type=int, required=True)
    pc.add_argument("--batches", type=int, default=200)
    pc.add_argument("--size", type=int, default=1024 * 1024)
    pc.add_argument("--sleep-ms", type=float, default=20.0)
    pc.add_argument("--confirm", required=True)
    pc.set_defaults(func=worker_crash_publisher)

    pf = sub.add_parser("fault-commit")
    pf.add_argument("--root", required=True)
    pf.add_argument("--point", required=True)
    pf.add_argument("--size", type=int, default=1024 * 1024)
    pf.set_defaults(func=worker_fault_commit)

    ps = sub.add_parser("scenario")
    ps.add_argument("--root", default=None, help="scenario directory (default: temp)")
    ps.add_argument("--size-mib", type=int, default=DEFAULT_SIZE_MIB)
    ps.add_argument("--keep", action="store_true")
    ps.set_defaults(func=lambda a: run_scenario_cli(a))
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
