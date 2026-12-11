# -*- coding: utf-8 -*-
"""End-to-end and crash/concurrency tests for minidump.consult.

Run directly (no pytest required)::

    python3 tests/test_consult.py

The representative 16 MiB scenario lives in
``TestRepresentativeScenario`` and exercises the exact numbers from the task
brief through independent reader/compaction/verifier processes.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import random
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
WORKSPACE = TESTS_DIR.parents[0]
for path in (str(WORKSPACE), str(TESTS_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)

from minidump import consult as cs  # noqa: E402
from minidump.consult import (  # noqa: E402
    AttachmentNotFound,
    BatchValidationError,
    ConsultLibrary,
    Put,
    Remove,
    ViewReleased,
)
import consult_harness as harness  # noqa: E402

PY = sys.executable
HARNESS = TESTS_DIR / "consult_harness.py"
ROOT_SHIM = WORKSPACE / "consult.py"
MI = 1024 * 1024
LIMIT_56_MIB = 56 * MI


class TempLibraryCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="consult-test-")
        self.base = Path(self.tmp.name)
        self.root = self.base / "library"
        self.sources = self.base / "sources"
        self.sources.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def make_source(self, name: str, data: bytes) -> Path:
        path = self.sources / name
        path.write_bytes(data)
        return path

    def lib(self) -> ConsultLibrary:
        return ConsultLibrary(self.root)


class TestBasicBatch(TempLibraryCase):
    def test_01_multi_op_batch_roundtrip_and_export(self) -> None:
        lib = self.lib()
        a = random.Random(1).randbytes(123_456)
        b = random.Random(2).randbytes(77_777)
        path_a = self.make_source("a.dmp", a)
        path_b = self.make_source("b.dmp", b)

        result = lib.commit_batch("T-1", [
            Put("a.dmp", path_a),
            Put("b.dmp", io.BytesIO(b)),
        ])
        self.assertEqual(result.seq, 1)
        self.assertEqual(result.put, ["a.dmp", "b.dmp"])
        self.assertEqual(result.operations, 2)

        items = lib.list_attachments("T-1")
        self.assertEqual([i.name for i in items], ["a.dmp", "b.dmp"])
        self.assertEqual(items[0].size, len(a))
        self.assertEqual(items[0].sha256, hashlib.sha256(a).hexdigest())

        self.assertEqual(lib.read_attachment("T-1", "a.dmp"), a)
        self.assertEqual(lib.read_attachment("T-1", "b.dmp"), b)

        # Tuple / mapping operation forms are accepted.
        c = b"mapping-form"
        lib.commit_batch("T-1", [
            ("put", "c.dmp", c),
            {"op": "register", "name": "d.dmp", "data": b"dict-form"},
        ])
        self.assertEqual(lib.read_attachment("T-1", "c.dmp"), c)
        self.assertEqual(lib.read_attachment("T-1", "d.dmp"), b"dict-form")

        # Streaming export to a caller-chosen path (outside the library).
        dest = self.base / "out" / "a-copy.dmp"
        exported = lib.export_attachment("T-1", "a.dmp", dest)
        self.assertEqual(dest.read_bytes(), a)
        self.assertEqual(exported.sha256, hashlib.sha256(a).hexdigest())

        # Export into an existing directory uses the attachment name.
        out_dir = self.base / "exports"
        out_dir.mkdir()
        lib.export_attachment("T-1", "b.dmp", out_dir)
        self.assertEqual((out_dir / "b.dmp").read_bytes(), b)

        # A binary stream handle works too.
        with lib.open_attachment("T-1", "a.dmp") as handle:
            self.assertEqual(handle.read(), a)

    def test_02_failed_batch_is_wholly_invisible(self) -> None:
        lib = self.lib()
        lib.commit_batch("T-1", [Put("keep.dmp", b"keep-bytes")])
        seq_before = lib.stats().seq
        names_before = [i.name for i in lib.list_attachments("T-1")]

        # Validation failure (remove a missing name) must not publish anything.
        with self.assertRaises(AttachmentNotFound):
            lib.commit_batch("T-1", [
                Put("new.dmp", b"new-bytes"),
                Remove("ghost.dmp"),
            ])
        self.assertEqual(lib.stats().seq, seq_before)
        self.assertEqual(
            [i.name for i in lib.list_attachments("T-1")], names_before
        )
        self.assertEqual(lib.read_attachment("T-1", "keep.dmp"), b"keep-bytes")
        with self.assertRaises(AttachmentNotFound):
            lib.read_attachment("T-1", "new.dmp")

        # Invalid names / unknown ops are rejected before any staging.
        for bad_ops in (
            [Put("../escape.dmp", b"x")],
            [Put("a/b.dmp", b"x")],
            [("frobnicate", "x.dmp")],
            [],
        ):
            with self.assertRaises(BatchValidationError):
                lib.commit_batch("T-1", bad_ops)
        self.assertEqual(lib.stats().seq, seq_before)
        tmp_files = list((self.root / "tmp").glob("*"))
        self.assertEqual(tmp_files, [])

    def test_03_within_batch_put_remove_ordering(self) -> None:
        lib = self.lib()
        lib.commit_batch("T", [Put("old.dmp", b"old")])

        # Put a new name and remove the old in the same atomic batch.
        r = lib.commit_batch("T", [
            Put("new.dmp", b"new"),
            Remove("old.dmp"),
        ])
        self.assertEqual(r.removed, ["old.dmp"])
        self.assertEqual([i.name for i in lib.list_attachments("T")], ["new.dmp"])

        # A name added and removed inside one batch never appears.
        lib.commit_batch("T", [
            Put("transient.dmp", b"x"),
            Remove("transient.dmp"),
        ])
        self.assertEqual([i.name for i in lib.list_attachments("T")], ["new.dmp"])

        # Remove then re-put the same name ends with the new content.
        lib.commit_batch("T", [
            Remove("new.dmp"),
            Put("new.dmp", b"resurrected"),
        ])
        self.assertEqual(lib.read_attachment("T", "new.dmp"), b"resurrected")

    def test_04_input_file_can_be_moved_after_registration(self) -> None:
        lib = self.lib()
        source = self.make_source("dump.dmp", b"persisted-bytes" * 1000)
        lib.commit_batch("T", [Put("dump.dmp", source)])
        moved = self.base / "moved" / "dump.dmp"
        moved.parent.mkdir()
        shutil.move(str(source), str(moved))
        source.unlink(missing_ok=True)
        self.assertFalse((self.sources / "dump.dmp").exists())
        self.assertEqual(lib.read_attachment("T", "dump.dmp"), b"persisted-bytes" * 1000)

    def test_05_identical_content_is_stored_once(self) -> None:
        lib = self.lib()
        same = os.urandom(50_000)
        lib.commit_batch("T", [
            Put("a.dmp", same),
            Put("b.dmp", same),
        ])
        lib.commit_batch("OTHER", [Put("a.dmp", same)])
        stats = lib.stats()
        self.assertEqual(stats.blob_files, 1)
        self.assertEqual(stats.blob_logical_bytes, len(same))

    def test_06_cli_end_to_end(self) -> None:
        source = self.make_source("cli.dmp", b"cli-original-bytes" * 50)
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        def run(*args: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [PY, str(ROOT_SHIM), *args], cwd=str(WORKSPACE), env=env,
                capture_output=True, text=True, timeout=120,
            )

        rc = run("init", str(self.root))
        self.assertEqual(rc.returncode, 0, rc.stderr)

        rc = run("--json", "put", str(self.root), "TICKET", "cli.dmp", str(source))
        self.assertEqual(rc.returncode, 0, rc.stderr)
        put_report = json.loads(rc.stdout)
        self.assertEqual(put_report["attachments"][0]["sha256"],
                         hashlib.sha256(source.read_bytes()).hexdigest())

        rc = run("--json", "save-view", str(self.root), "TICKET")
        self.assertEqual(rc.returncode, 0, rc.stderr)
        view_id = json.loads(rc.stdout)["id"]
        self.assertEqual(view_id, "V-000001")

        rc = run("--json", "list", str(self.root), "TICKET", "--view", view_id)
        self.assertEqual(rc.returncode, 0, rc.stderr)
        listed = json.loads(rc.stdout)
        self.assertEqual([item["name"] for item in listed], ["cli.dmp"])

        dest = self.base / "cli-out.dmp"
        rc = run("fetch", str(self.root), "TICKET", "cli.dmp", str(dest),
                 "--view", view_id)
        self.assertEqual(rc.returncode, 0, rc.stderr)
        self.assertEqual(dest.read_bytes(), source.read_bytes())

        rc = run("--json", "compact", str(self.root))
        self.assertEqual(rc.returncode, 0, rc.stderr)
        compact_report = json.loads(rc.stdout)
        self.assertEqual(compact_report["removed_blobs"], 0)

        rc = run("--json", "views", str(self.root), "--all")
        self.assertEqual(rc.returncode, 0, rc.stderr)
        self.assertEqual(json.loads(rc.stdout)[0]["id"], view_id)

        # Missing library with create=False semantics via a fresh path.
        missing = self.base / "nope"
        rc = subprocess.run(
            [PY, "-c",
             "import sys; sys.path.insert(0, %r); "
             "from minidump.consult import ConsultLibrary; "
             "ConsultLibrary(%r, create=False)" % (str(WORKSPACE), str(missing))],
            capture_output=True, text=True,
        )
        self.assertNotEqual(rc.returncode, 0)


class TestViewsAndRestore(TempLibraryCase):
    def _build_history(self) -> tuple[ConsultLibrary, cs.ViewInfo, cs.ViewInfo]:
        lib = self.lib()
        a0 = b"A0-" + os.urandom(40_000)
        b0 = b"B0-" + os.urandom(40_000)
        a1 = b"A1-" + os.urandom(40_000)
        b2 = b"B2-" + os.urandom(40_000)
        lib.commit_batch("WO-1", [Put("a.dmp", a0), Put("b.dmp", b0)])
        v0 = lib.save_view("WO-1")
        lib.commit_batch("WO-1", [Put("a.dmp", a1)])
        v1 = lib.save_view("WO-1")
        lib.restore_view(v0.id)
        lib.commit_batch("WO-1", [Put("b.dmp", b2)])
        # Stash expected bytes on the test instance for assertions.
        self.expected = {"a0": a0, "b0": b0, "a1": a1, "b2": b2}
        return lib, v0, v1

    def test_01_views_survive_reopen_and_are_independent(self) -> None:
        lib, v0, v1 = self._build_history()
        self.assertEqual(v0.id, "V-000001")
        self.assertEqual(v1.id, "V-000002")

        # A brand-new handle (as another process / service restart would use).
        reopened = ConsultLibrary(self.root)
        self.assertEqual(
            {i.name: i.sha256 for i in reopened.list_attachments("WO-1", view=v0.id)},
            {"a.dmp": hashlib.sha256(self.expected["a0"]).hexdigest(),
             "b.dmp": hashlib.sha256(self.expected["b0"]).hexdigest()},
        )
        self.assertEqual(
            reopened.read_attachment("WO-1", "a.dmp", view=v1.id),
            self.expected["a1"],
        )
        # Current after restore+replace: a0 + b2.
        current = reopened.attachment_map("WO-1")
        self.assertEqual(current["a.dmp"].sha256,
                         hashlib.sha256(self.expected["a0"]).hexdigest())
        self.assertEqual(current["b.dmp"].sha256,
                         hashlib.sha256(self.expected["b2"]).hexdigest())

        # Module-level functional API works against the same storage.
        self.assertEqual(
            cs.get_attachment(self.root, "WO-1", "b.dmp", view=v0.id),
            self.expected["b0"],
        )
        views = cs.list_views(self.root, "WO-1")
        self.assertEqual([v.id for v in views], ["V-000001", "V-000002"])

    def test_02_release_makes_number_unopenable_but_keeps_others(self) -> None:
        lib, v0, v1 = self._build_history()
        info = lib.release_view(v1.id)
        self.assertTrue(info.released)
        # Idempotent release.
        again = lib.release_view(v1.id)
        self.assertTrue(again.released)

        with self.assertRaises(ViewReleased):
            lib.get_view(v1.id)
        with self.assertRaises(cs.ViewNotFound):
            lib.get_view("V-999999")
        with self.assertRaises(ViewReleased):
            lib.read_attachment("WO-1", "a.dmp", view=v1.id)
        # include_released still enumerates the tombstone.
        all_views = lib.list_views("WO-1", include_released=True)
        self.assertEqual({v.id for v in all_views}, {"V-000001", "V-000002"})
        active = lib.list_views("WO-1")
        self.assertEqual([v.id for v in active], ["V-000001"])
        # The initial view is untouched and fully readable.
        self.assertEqual(
            lib.read_attachment("WO-1", "b.dmp", view=v0.id),
            self.expected["b0"],
        )
        # Releasing an unknown id is an error.
        with self.assertRaises(cs.ViewNotFound):
            lib.release_view("V-404")

    def test_03_restore_then_continue_and_other_views_survive(self) -> None:
        lib, v0, v1 = self._build_history()
        # Restore the second view (a1+b0) as current, then keep receiving.
        lib.restore_view(v1.id)
        lib.commit_batch("WO-1", [Put("c.dmp", b"new-after-restore")])

        current_names = sorted(i.name for i in lib.list_attachments("WO-1"))
        self.assertEqual(current_names, ["a.dmp", "b.dmp", "c.dmp"])
        self.assertEqual(lib.read_attachment("WO-1", "a.dmp"), self.expected["a1"])
        self.assertEqual(lib.read_attachment("WO-1", "b.dmp"), self.expected["b0"])
        self.assertEqual(lib.read_attachment("WO-1", "c.dmp"), b"new-after-restore")

        # The pre-existing initial view still returns its own old map.
        self.assertEqual(
            lib.read_attachment("WO-1", "a.dmp", view=v0.id), self.expected["a0"]
        )
        self.assertEqual(
            lib.read_attachment("WO-1", "b.dmp", view=v0.id), self.expected["b0"]
        )
        # Restoring a released view is rejected.
        lib.release_view(v0.id)
        with self.assertRaises(ViewReleased):
            lib.restore_view(v0.id)

    def test_04_single_ticket_auto_resolution_and_aliases(self) -> None:
        lib = self.lib()
        lib.commit_batch("ONLY", [Put("x.dmp", b"x")])
        # ticket may be omitted when exactly one ticket exists.
        items = lib.list_attachments()
        self.assertEqual([i.name for i in items], ["x.dmp"])
        self.assertEqual(lib.read_attachment(None, "x.dmp"), b"x")
        view = lib.save_view()
        self.assertEqual(view.ticket, "ONLY")

        # Class aliases and alternative module import.
        self.assertIs(cs.ConsultStore, cs.ConsultLibrary)
        from minidump.consultation import ConsultationLibrary  # noqa: E402
        self.assertIs(ConsultationLibrary, cs.ConsultLibrary)
        import consultlib as root_alias  # noqa: E402
        self.assertIs(root_alias.ConsultLib, cs.ConsultLibrary)

        # Two tickets -> explicit ticket required.
        lib.commit_batch("SECOND", [Put("y.dmp", b"y")])
        with self.assertRaises(BatchValidationError):
            lib.list_attachments()

    def test_05_view_handle_and_vocabulary_aliases(self) -> None:
        lib = self.lib()
        payload = b"handle-bytes" * 500
        source = self.make_source("h.dmp", payload)
        # Alternative write vocabulary.
        lib.add_attachment("T", "h.dmp", source)
        view = lib.pin_view("T")
        self.assertIsInstance(view, cs.ViewInfo)

        handle = lib.open_view(view.id)
        self.assertIsInstance(handle, cs.ViewHandle)
        self.assertEqual(str(handle), view.id)
        self.assertEqual(handle.names(), ["h.dmp"])
        self.assertEqual(handle.read("h.dmp"), payload)
        out = self.base / "handle-export.dmp"
        handle.export("h.dmp", out)
        self.assertEqual(out.read_bytes(), payload)
        with handle.open("h.dmp") as fh:
            self.assertEqual(fh.read(len(b"handle-bytes")), b"handle-bytes")

        # Module-level handle and read aliases.
        module_handle = cs.open_view(self.root, view.id)
        self.assertEqual(module_handle.read("h.dmp"), payload)
        self.assertEqual(lib.get_file("T", "h.dmp", view=view.id), payload)
        self.assertEqual(lib.download("T", "h.dmp", self.base / "dl.dmp",
                                     view=view.id).size, len(payload))

        # Restore/release through the handle.
        lib.commit_batch("T", [Put("h.dmp", b"changed")])
        self.assertEqual(handle.refresh().read("h.dmp"), payload)
        handle.restore()
        self.assertEqual(lib.read_attachment("T", "h.dmp"), payload)
        handle.release()
        with self.assertRaises(ViewReleased):
            lib.open_view(view.id)


class TestConcurrentProcesses(TempLibraryCase):
    def _worker_env(self, **extra: str) -> dict:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.update(extra)
        return env

    def test_01_two_writers_no_lost_updates_and_reader_stable(self) -> None:
        root = str(self.root)
        result_file = self.base / "reader-loop.json"
        reader = subprocess.Popen(
            [PY, str(HARNESS), "reader-loop", "--root", root,
             "--ticket", "shared", "--duration", "8",
             "--result", str(result_file)],
            cwd=str(WORKSPACE), env=self._worker_env(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        writers = [
            subprocess.Popen(
                [PY, str(HARNESS), "writer", "--root", root, "--wid", str(wid),
                 "--ticket", "shared", "--batches", "25", "--size", "65536",
                 "--unique-names"],
                cwd=str(WORKSPACE), env=self._worker_env(),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for wid in (0, 1)
        ]
        for proc in writers:
            out, err = proc.communicate(timeout=180)
            self.assertEqual(proc.returncode, 0, f"writer failed: {err}\n{out}")
        reader_out, reader_err = reader.communicate(timeout=60)
        self.assertEqual(reader.returncode, 0, reader_err or reader_out)
        reader_result = json.loads(result_file.read_text())
        self.assertTrue(reader_result["ok"], reader_result)
        self.assertGreaterEqual(reader_result["iterations"], 1)

        # Exactly 50 unique attachments, every byte correct -> no lost update.
        lib = ConsultLibrary(self.root)
        items = lib.list_attachments("shared")
        self.assertEqual(len(items), 50)
        names = {item.name for item in items}
        expected_names = {f"w{wid}-{i:04d}.dmp" for wid in (0, 1) for i in range(25)}
        self.assertEqual(names, expected_names)
        for wid in (0, 1):
            for i in range(25):
                name = f"w{wid}-{i:04d}.dmp"
                expected = harness.payload_for(wid * 1_000_003 + i, 64 * 1024)
                self.assertEqual(lib.read_attachment("shared", name), expected, name)

        report = lib.compact()
        self.assertEqual(report.removed_blobs, 0)  # all 50 are current
        self.assertTrue(lib.verify().ok)

    def test_02_cross_process_retained_views_survive_compaction(self) -> None:
        root = str(self.root)
        proc = subprocess.run(
            [PY, str(HARNESS), "writer", "--root", root, "--wid", "9",
             "--ticket", "views-ticket", "--batches", "5", "--size", "65536",
             "--save-views"],
            cwd=str(WORKSPACE), env=self._worker_env(),
            capture_output=True, text=True, timeout=180,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        checks = []
        for i in range(5):
            checks.append({
                "ticket": "views-ticket", "view": f"VW-9-{i:05d}",
                "name": "dump.dmp",
                "sha256": hashlib.sha256(
                    harness.payload_for(9 * 1_000_003 + i, 64 * 1024)
                ).hexdigest(),
                "size": 64 * 1024,
            })
        spec = self.base / "views-spec.json"
        spec.write_text(json.dumps({"root": root, "checks": checks}))
        result = self.base / "views-verify.json"
        ver = subprocess.run(
            [PY, str(HARNESS), "verify", "--root", root,
             "--spec", str(spec), "--result", str(result)],
            cwd=str(WORKSPACE), env=self._worker_env(),
            capture_output=True, text=True, timeout=180,
        )
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertTrue(json.loads(result.read_text())["ok"])

        # Release the oldest view in-process; its version blob becomes garbage.
        lib = ConsultLibrary(self.root)
        lib.release_view("VW-9-00000")
        compact = lib.compact()
        self.assertGreaterEqual(compact.removed_blobs, 1)
        self.assertTrue(lib.verify().ok)
        # The other four views still return their own bytes.
        for i in range(1, 5):
            data = lib.read_attachment("views-ticket", "dump.dmp",
                                       view=f"VW-9-{i:05d}")
            self.assertEqual(
                hashlib.sha256(data).hexdigest(),
                checks[i]["sha256"],
            )
        with self.assertRaises(ViewReleased):
            lib.get_view("VW-9-00000")


class TestCrashRecovery(TempLibraryCase):
    def _env(self, **extra: str) -> dict:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.update(extra)
        return env

    def test_01_sigkill_publisher_confirmed_views_remain_intact(self) -> None:
        root = str(self.root)
        confirm = self.base / "confirm.jsonl"
        proc = subprocess.Popen(
            [PY, str(HARNESS), "crash-publisher", "--root", root,
             "--seed", "42", "--batches", "2000", "--size", str(256 * 1024),
             "--sleep-ms", "10", "--confirm", str(confirm)],
            cwd=str(WORKSPACE), env=self._env(),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        # Kill as soon as a meaningful number of batches is confirmed.
        deadline = time.monotonic() + 30
        records: list[dict] = []
        while time.monotonic() < deadline:
            if confirm.exists():
                records = [
                    json.loads(line) for line in confirm.read_text().splitlines() if line
                ]
                if len(records) >= 40:
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        proc.kill()
        proc.wait(timeout=15)
        self.assertGreaterEqual(len(records), 10, "no batches confirmed before kill")

        # Storage reopens and every confirmed view is complete byte-for-byte.
        lib = ConsultLibrary(self.root)
        self.assertTrue(lib.verify().ok)
        for rec in records:
            view = lib.get_view(rec["view"])
            self.assertFalse(view.released)
            data = lib.read_attachment(f"crash-ticket-42", "dump.dmp", view=view.id)
            self.assertEqual(hashlib.sha256(data).hexdigest(), rec["sha256"], rec)
            self.assertEqual(len(data), rec["size"])

        # Compaction must keep every pinned view and sweep the killed in-flight
        # orphan staging/blob; afterwards everything still reads.
        report = lib.compact()
        self.assertTrue(lib.verify().ok)
        for rec in records[:: max(1, len(records) // 8)]:
            data = lib.read_attachment("crash-ticket-42", "dump.dmp", view=rec["view"])
            self.assertEqual(hashlib.sha256(data).hexdigest(), rec["sha256"])

        # Publishing continues after recovery.
        result = lib.commit_batch("after-crash", [Put("n.dmp", b"recovered")])
        self.assertEqual(lib.read_attachment("after-crash", "n.dmp"), b"recovered")
        self.assertGreaterEqual(report.reclaimed_bytes, 0)

    def test_02_commit_fault_points_reopen_and_continue(self) -> None:
        for point in ("commit-stage-done", "commit-state-tmp",
                      "commit-state-replaced"):
            with self.subTest(point=point):
                case_root = self.base / f"fault-{point.replace('-', '_')}"
                case_root.mkdir()
                # The worker arms the fault seam only after opening the lib.
                proc = subprocess.run(
                    [PY, str(HARNESS), "fault-commit", "--root", str(case_root),
                     "--point", point, "--size", str(512 * 1024)],
                    cwd=str(WORKSPACE), env=self._env(),
                    capture_output=True, text=True, timeout=120,
                )
                self.assertEqual(proc.returncode, -9,
                                 f"{point}: rc={proc.returncode} "
                                 f"stdout={proc.stdout} stderr={proc.stderr}")

                # Reopen must always work after a killed publisher.
                lib = ConsultLibrary(case_root)
                self.assertTrue(lib.verify().ok)

                # A compaction completes after the crash and cleans temps.
                report = lib.compact()
                self.assertTrue(lib.verify().ok)
                leftover_temps = [
                    p for p in (case_root / "meta").iterdir()
                    if p.name.endswith(".tmp") or p.name.startswith(".state.")
                ]
                self.assertEqual(leftover_temps, [])

                # Continued publishing works.
                lib.commit_batch("resume", [Put("ok.dmp", b"alive")])
                self.assertEqual(lib.read_attachment("resume", "ok.dmp"), b"alive")

                # At the atomic switch point the confirmed batch is present
                # and its bytes are intact; at earlier points it is absent
                # (both outcomes are allowed for an unconfirmed batch).
                if point == "commit-state-replaced":
                    data = lib.read_attachment(
                        f"fault-ticket-{point}", "fault.dmp"
                    )
                    self.assertEqual(
                        hashlib.sha256(data).hexdigest(),
                        hashlib.sha256(harness.payload_for(0xF00D, 512 * 1024)).hexdigest(),
                    )
                else:
                    self.assertNotIn(f"fault-ticket-{point}", lib.tickets())
                self.assertGreaterEqual(report.logical_bytes_after, 0)

    def _build_compact_crash_library(self, root: Path) -> tuple[bytes, bytes, str]:
        """One retained initial version plus eight replaced versions."""
        lib = ConsultLibrary(root)
        kept = harness.payload_for(0xCAFE, 1 * MI)
        current = kept
        lib.commit_batch("C", [Put("dump.dmp", kept)])
        view = lib.save_view("C")
        for i in range(8):
            current = harness.payload_for(0xBEEF + i, 1 * MI)
            lib.commit_batch("C", [Put("dump.dmp", current)])
        return kept, current, view.id

    def test_02b_compact_fault_points_recover_and_finish(self) -> None:
        for point in ("compact-after-delete", "compact-state-replaced"):
            with self.subTest(point=point):
                case_root = self.base / f"compact-fault-{point.replace('-', '_')}"
                case_root.mkdir()
                kept, current, view_id = self._build_compact_crash_library(case_root)

                proc = subprocess.run(
                    [PY, "-m", "minidump.consult", "compact", str(case_root),
                     "--json"],
                    cwd=str(WORKSPACE),
                    env=self._env(MINIDUMP_CONSULT_FAULT_POINT=point),
                    capture_output=True, text=True, timeout=300,
                )
                self.assertEqual(proc.returncode, -9,
                                 f"{point}: rc={proc.returncode} "
                                 f"stderr={proc.stderr}")

                # Storage reopens; a second, uninterrupted compaction finishes.
                lib = ConsultLibrary(case_root)
                self.assertTrue(lib.verify().ok)
                report = lib.compact()
                self.assertTrue(lib.verify().ok)
                self.assertEqual(
                    lib.read_attachment("C", "dump.dmp", view=view_id), kept
                )
                self.assertEqual(lib.read_attachment("C", "dump.dmp"), current)
                stats = lib.stats()
                # Only the retained V0 blob and the current blob survive
                # (they are distinct 1 MiB contents).
                self.assertEqual(stats.blob_files, 2)
                self.assertEqual(stats.blob_dead_bytes, 0)
                self.assertLess(stats.total_logical_bytes, 2 * MI + 64 * 1024)

    def test_03_torn_index_falls_back_to_backup(self) -> None:
        lib = self.lib()
        lib.commit_batch("T", [Put("d.dmp", b"index-backup-test" * 100)])
        view = lib.save_view("T")
        state_path = self.root / "meta" / "state.json"
        backup_path = self.root / "meta" / "state.json.bak"
        self.assertTrue(state_path.exists() and backup_path.exists())

        # Simulate a partial/truncated active index write.
        state_path.write_bytes(b'{"format": "minidump-consult-library", "seq": ')
        reopened = ConsultLibrary(self.root)  # falls back to state.json.bak
        self.assertEqual(
            reopened.read_attachment("T", "d.dmp", view=view.id),
            b"index-backup-test" * 100,
        )

        # Losing the active file entirely also recovers from the backup.
        state_path.unlink()
        reopened2 = ConsultLibrary(self.root)
        self.assertEqual(
            reopened2.read_attachment("T", "d.dmp"), b"index-backup-test" * 100
        )

        # A half-written temp index alongside is ignored and later swept.
        junk = self.root / "meta" / ".state.999.deadbeef.tmp"
        junk.write_bytes(b"{not valid json")
        ConsultLibrary(self.root).compact()
        self.assertFalse(junk.exists())


class TestRepresentativeScenario(unittest.TestCase):
    """The task's numerical acceptance scenario with real 16 MiB originals."""

    def test_representative_16mib_topology_and_56mib_bound(self) -> None:
        with tempfile.TemporaryDirectory(prefix="consult-rep-") as tmp:
            base = Path(tmp) / "scenario"
            report = harness.run_representative_scenario(
                base, size_mib=16, log=lambda *_: None
            )

            self.assertTrue(report["ok"], report)
            a = report["assertions"]
            self.assertEqual(a["live_distinct_originals"], 3)
            self.assertEqual(a["live_bytes"], 3 * 16 * MI)
            self.assertGreaterEqual(a["dead_originals_reclaimed"], 4)
            self.assertGreaterEqual(a["dead_bytes_reclaimed"], 4 * 16 * MI)
            self.assertLessEqual(a["total_logical_bytes_after"], LIMIT_56_MIB)
            self.assertGreaterEqual(a["reader_passes_during_compact"], 2)
            # The tight budget leaves room only for metadata/index/lock.
            self.assertLess(a["total_logical_bytes_after"] - 3 * 16 * MI, 8 * MI)

            # Direct filesystem cross-check of the final library accounting.
            library = base / "library"
            total = sum(p.stat().st_size for p in library.rglob("*") if p.is_file())
            self.assertEqual(total, report["after_compact"]["total_logical_bytes"])
            self.assertLessEqual(total, LIMIT_56_MIB)
            blob_total = sum(
                p.stat().st_size
                for p in (library / "blobs").rglob("*") if p.is_file()
            )
            self.assertEqual(blob_total, 3 * 16 * MI)


class TestMinidumpIntegration(TempLibraryCase):
    @staticmethod
    def _build_amd64_dump(path: Path, payload: bytes) -> None:
        """Build a parseable Windows x64 Minidump with one Memory64 segment."""
        import struct as _struct

        def system_info_blob(csd_rva: int) -> bytes:
            return _struct.pack(
                "<HHHBBIIIIIHHQQ", 9, 6, 0x170A, 4, 1, 10, 0, 19045, 2,
                csd_rva, 0, 0, 0, 0,
            )

        csd = _struct.pack("<I", 10) + "Windows 10".encode("utf-16-le")
        csd_rva = 128
        sysinfo = system_info_blob(csd_rva)
        memory_table = _struct.pack("<QQ", 1, 0x10000)
        memory_table += _struct.pack("<QQ", 0x10000000, len(payload))
        header = _struct.pack("<4sIIIIIQ", b"MDMP", 1, 3, 32, 0, 1_700_000_000, 0x2)
        buf = bytearray(0x10000)
        buf[0:32] = header
        buf[32:44] = _struct.pack("<III", 7, len(sysinfo), 80)
        buf[44:56] = _struct.pack("<III", 4, 4, 152)
        buf[56:68] = _struct.pack("<III", 9, len(memory_table), 160)
        buf[80:80 + len(sysinfo)] = sysinfo
        buf[csd_rva:csd_rva + len(csd)] = csd
        buf[152:156] = _struct.pack("<I", 0)
        buf[160:160 + len(memory_table)] = memory_table
        buf.extend(payload)
        path.write_bytes(bytes(buf))

    def test_registered_dump_opens_with_minidump_reader(self) -> None:
        from minidump.minidumpfile import MinidumpFile

        payload = random.Random(0xD00D).randbytes(256 * 1024)
        dump_path = self.make_source("case-001.dmp", b"")
        self._build_amd64_dump(dump_path, payload)
        original = dump_path.read_bytes()

        lib = self.lib()
        lib.commit_batch("CASE-001", [Put("case-001.dmp", dump_path)])
        view = lib.save_view("CASE-001")

        retrieved = lib.read_attachment("CASE-001", "case-001.dmp", view=view.id)
        self.assertEqual(retrieved, original)

        mf = MinidumpFile.parse_bytes(retrieved)
        self.assertIsNotNone(mf.memory_segments_64)
        segments = mf.memory_segments_64.memory_segments
        self.assertEqual(len(segments), 1)
        self.assertEqual((segments[0].start_virtual_address, segments[0].size),
                         (0x10000000, len(payload)))
        reader = mf.get_reader()
        self.assertEqual(reader.read(0x10000000, 64), payload[:64])
        self.assertEqual(
            reader.read(0x10000000 + len(payload) - 64, 64), payload[-64:]
        )

        # After compaction the dump still opens identically.
        lib.compact()
        after = lib.read_attachment("CASE-001", "case-001.dmp", view=view.id)
        self.assertEqual(after, original)
        mf2 = MinidumpFile.parse_bytes(after)
        self.assertEqual(
            mf2.get_reader().read(0x10000000 + 1000, 32), payload[1000:1032]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

