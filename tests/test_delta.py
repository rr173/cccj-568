# -*- coding: utf-8 -*-
"""End-to-end tests for minidump.delta.

The large scenario intentionally reproduces the task's numbers:
* 22 MiB common VA range starting at a 64 KiB-aligned address;
* 2 MiB unique memory in each dump;
* old/new memory payloads total 24 MiB each;
* less than 128 KiB of non-payload prefix bytes in the two fixtures;
* the new dump splits the common range into two 11 MiB segments and places
  memory at a different file RVA/order than the old dump;
* two 64 KiB-aligned common blocks in the receiver's old copy are corrupted.
"""

from __future__ import annotations

import io
import os
import random
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORKSPACE))

from minidump import delta as md  # noqa: E402
from minidump.minidumpfile import MinidumpFile  # noqa: E402

KI = 1024
MI = 1024 * KI
BLOCK = 64 * KI
QUOTA = 3 * MI

COMMON_VA = 0x10000000  # 64 KiB aligned (indeed much more aligned).
OLD_UNIQUE_VA = 0x20000000
NEW_UNIQUE_VA = 0x30000000
COMMON_SIZE = 22 * MI
UNIQUE_SIZE = 2 * MI
COMMON_SPLIT = 11 * MI

BAD_VA_1 = COMMON_VA + 2 * MI
BAD_VA_2 = COMMON_VA + 18 * MI


def deterministic_bytes(size: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(size)


COMMON_MEMORY = deterministic_bytes(COMMON_SIZE, 0x4D44_4D50_0001)
OLD_UNIQUE_MEMORY = deterministic_bytes(UNIQUE_SIZE, 0x4F4C_445F_554E)
NEW_UNIQUE_MEMORY = deterministic_bytes(UNIQUE_SIZE, 0x4E45_575F_554E)


def system_info_blob(csd_rva: int) -> bytes:
    # MINIDUMP_SYSTEM_INFO for AMD64: 48 bytes.
    return struct.pack(
        "<HHHBBIIIIIHHQQ",
        9,          # ProcessorArchitecture = AMD64
        6,          # ProcessorLevel
        0x170A,     # ProcessorRevision
        4,          # NumberOfProcessors
        1,          # ProductType = VER_NT_WORKSTATION
        10, 0, 19045, 2,  # Windows 10 22H2, Win32 NT platform
        csd_rva,
        0,          # SuiteMask
        0,          # Reserved2
        0, 0,       # AMD64 ProcessorFeatures
    )


def csd_string_blob(text: str = "Windows 10") -> bytes:
    encoded = text.encode("utf-16-le")
    return struct.pack("<I", len(encoded)) + encoded


def build_memory64_dump(
    path: Path,
    *,
    timestamp: int,
    memory_base_rva: int,
    descriptors: list[tuple[int, bytes]],
) -> None:
    """Build a parseable Minidump with SystemInfo, empty ModuleList, Memory64."""
    csd = csd_string_blob()
    csd_rva = 128
    sysinfo = system_info_blob(csd_rva)
    assert len(sysinfo) == 48
    assert len(csd) == 24  # length field + 10 UTF-16 code units.

    memory_table = struct.pack("<QQ", len(descriptors), memory_base_rva)
    for va, data in descriptors:
        memory_table += struct.pack("<QQ", va, len(data))

    total_streams = 3
    header = struct.pack(
        "<4sIIIIIQ",
        b"MDMP",
        1,                # Version
        total_streams,    # NumberOfStreams
        32,               # StreamDirectoryRva
        0,                # CheckSum
        timestamp,
        0x2,              # Flags = MiniDumpWithFullMemory
    )
    assert len(header) == 32

    buf = bytearray(memory_base_rva)
    buf[0:32] = header
    # Directory at RVA 32: SystemInfo(7), ModuleList(4), Memory64List(9).
    buf[32:44] = struct.pack("<III", 7, len(sysinfo), 80)
    buf[44:56] = struct.pack("<III", 4, 4, 152)
    buf[56:68] = struct.pack("<III", 9, len(memory_table), 160)

    buf[80:80 + len(sysinfo)] = sysinfo
    buf[csd_rva:csd_rva + len(csd)] = csd
    buf[152:156] = struct.pack("<I", 0)  # NumberOfModules = 0
    buf[160:160 + len(memory_table)] = memory_table

    for _va, data in descriptors:
        buf.extend(data)

    path.write_bytes(bytes(buf))


def build_memory_list_dump(path: Path, segments: list[tuple[int, bytes, int]]) -> None:
    """Build a small old-style MemoryListStream fixture with explicit RVAs."""
    table_rva = 64
    table = struct.pack("<I", len(segments))
    for va, data, file_rva in segments:
        table += struct.pack("<QII", va, len(data), file_rva)

    file_size = max(file_rva + len(data) for _va, data, file_rva in segments)
    buf = bytearray(file_size)
    header = struct.pack("<4sIIIIIQ", b"MDMP", 1, 1, 32, 0, 123, 0)
    buf[0:32] = header
    buf[32:44] = struct.pack("<III", 5, len(table), table_rva)
    buf[table_rva:table_rva + len(table)] = table
    for va, data, file_rva in segments:
        buf[file_rva:file_rva + len(data)] = data
    path.write_bytes(bytes(buf))


class DeltaScenarioTest(unittest.TestCase):
    tmp: tempfile.TemporaryDirectory
    old_path: Path
    new_path: Path
    corrupt_old_path: Path
    other_old_path: Path
    update_path: Path
    old_bytes: bytes
    new_bytes: bytes
    corrupt_bytes: bytes
    update_bytes: bytes

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory(prefix="mddelta-test-")
        root = Path(cls.tmp.name)

        cls.old_path = root / "old.dmp"
        cls.new_path = root / "new.dmp"
        cls.corrupt_old_path = root / "old-corrupt.dmp"
        cls.other_old_path = root / "other-sampling.dmp"
        cls.update_path = root / "new.mddelta"

        build_memory64_dump(
            cls.old_path,
            timestamp=1_700_000_000,
            memory_base_rva=0x10000,  # 64 KiB prefix in the old fixture.
            descriptors=[
                (COMMON_VA, COMMON_MEMORY),
                (OLD_UNIQUE_VA, OLD_UNIQUE_MEMORY),
            ],
        )
        build_memory64_dump(
            cls.new_path,
            timestamp=1_700_000_123,
            memory_base_rva=0x2000,  # 8 KiB prefix in the new fixture.
            descriptors=[
                # New unique payload is first in the file.
                (NEW_UNIQUE_VA, NEW_UNIQUE_MEMORY),
                # Common range is split into two contiguous VA segments.
                (COMMON_VA, COMMON_MEMORY[:COMMON_SPLIT]),
                (COMMON_VA + COMMON_SPLIT, COMMON_MEMORY[COMMON_SPLIT:]),
            ],
        )

        cls.old_bytes = cls.old_path.read_bytes()
        cls.new_bytes = cls.new_path.read_bytes()

        corrupt = bytearray(cls.old_bytes)
        old_common_file_offset = 0x10000
        for bad_va in (BAD_VA_1, BAD_VA_2):
            patch_offset = old_common_file_offset + (bad_va - COMMON_VA)
            corrupt[patch_offset:patch_offset + BLOCK] = b"\xCC" * BLOCK
        cls.corrupt_bytes = bytes(corrupt)
        cls.corrupt_old_path.write_bytes(cls.corrupt_bytes)

        # A different, valid sampling with no useful common VA coverage.
        other = bytearray(4 * KI + 0x1000)
        other_header = struct.pack("<4sIIIIIQ", b"MDMP", 1, 1, 32, 0, 999, 0)
        other[0:32] = other_header
        other[32:44] = struct.pack("<III", 9, 16 + 16, 64)
        other[64:80] = struct.pack("<QQ", 1, 0x1000)
        other[80:96] = struct.pack("<QQ", 0x50000000, 4 * KI)
        other[0x1000:0x2000] = deterministic_bytes(4 * KI, 0xDEAD)
        cls.other_old_path.write_bytes(bytes(other))

        report = md.create_update(
            cls.old_path, cls.new_path, cls.update_path, block_size=BLOCK
        )
        cls.update_bytes = cls.update_path.read_bytes()
        cls.report = report

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_01_representative_quota_and_byte_identical_restore(self) -> None:
        self.assertLessEqual(self.report.update_bytes, QUOTA)
        # Prefix/non-payload totals are exactly the two memory BaseRVAs here.
        self.assertEqual(0x10000 + 0x2000, 72 * KI)
        self.assertLess(0x10000 + 0x2000, 128 * KI)

        result = md.apply_update(self.old_path, self.update_path)
        self.assertEqual(result.data, self.new_bytes)
        self.assertEqual(result.target_sha256, md._sha256_hex(self.new_bytes))
        self.assertLessEqual(result.total_wire_bytes, QUOTA)
        self.assertEqual(result.total_refs, 352)  # 22 MiB / 64 KiB, split in new.
        self.assertEqual(result.ref_reused, 352)
        self.assertEqual(result.reused_bytes, COMMON_SIZE)
        self.assertFalse(result.exchange_used)

        output = Path(self.tmp.name) / "restored-good.dmp"
        written = md.apply_update(
            self.old_path, self.update_path, output
        )
        self.assertEqual(output.read_bytes(), self.new_bytes)
        self.assertEqual(written.output_path, str(output.resolve()))

        # The repository's normal Minidump reader must open the restored file.
        mf = MinidumpFile.parse_bytes(result.data)
        self.assertIsNotNone(mf.memory_segments_64)
        declared = [
            (segment.start_virtual_address, segment.size)
            for segment in mf.memory_segments_64.memory_segments
        ]
        self.assertEqual(
            declared,
            [
                (NEW_UNIQUE_VA, UNIQUE_SIZE),
                (COMMON_VA, COMMON_SPLIT),
                (COMMON_VA + COMMON_SPLIT, COMMON_SPLIT),
            ],
        )
        reader = mf.get_reader()
        checks = [
            (COMMON_VA, COMMON_MEMORY[:64]),
            (COMMON_VA + COMMON_SPLIT - 64, COMMON_MEMORY[COMMON_SPLIT - 64:COMMON_SPLIT]),
            (COMMON_VA + COMMON_SPLIT, COMMON_MEMORY[COMMON_SPLIT:COMMON_SPLIT + 64]),
            (BAD_VA_1 + 64, COMMON_MEMORY[BAD_VA_1 - COMMON_VA + 64:
                                         BAD_VA_1 - COMMON_VA + 128]),
            (NEW_UNIQUE_VA + UNIQUE_SIZE - 64, NEW_UNIQUE_MEMORY[-64:]),
        ]
        for va, expected in checks:
            self.assertEqual(reader.read(va, len(expected)), expected, hex(va))

    def test_02_corrupt_old_uses_supplement_within_quota(self) -> None:
        plan = md.plan_recovery(self.corrupt_bytes, self.update_bytes)
        self.assertEqual(plan.total_refs, 352)
        self.assertEqual(plan.matched_refs, 350)
        self.assertEqual(len(plan.missing), 2)
        self.assertEqual(plan.missing_bytes, 2 * BLOCK)
        self.assertEqual(
            sorted(op.va for op in plan.missing), [BAD_VA_1, BAD_VA_2]
        )

        # Without exchange, recovery must be explicitly impossible.
        missing_output = Path(self.tmp.name) / "must-not-exist.dmp"
        with self.assertRaises(md.RecoveryImpossibleError):
            md.apply_update_bytes(self.corrupt_bytes, self.update_bytes)
        self.assertFalse(missing_output.exists())

        # A pre-existing destination must not be replaced on failure.
        kept_output = Path(self.tmp.name) / "kept-sentinel.dmp"
        kept_output.write_bytes(b"ORIGINAL-OUTPUT-SENTINEL")
        rc = md.main(
            [
                "apply",
                str(self.corrupt_old_path),
                str(self.update_path),
                str(kept_output),
            ]
        )
        self.assertEqual(rc, 5)
        self.assertEqual(kept_output.read_bytes(), b"ORIGINAL-OUTPUT-SENTINEL")

        # Collector answers the request from its complete old dump.
        supplement = md.build_supplement(self.old_bytes, plan.request)
        parsed_sup = md.parse_supplement(supplement, request_bytes=plan.request)
        self.assertEqual(len(parsed_sup), 2)

        result = md.apply_update_bytes(
            self.corrupt_bytes,
            self.update_bytes,
            supplement_data=supplement,
        )
        self.assertEqual(result.data, self.new_bytes)
        self.assertTrue(result.exchange_used)
        self.assertEqual(result.ref_reused, 350)
        self.assertEqual(result.ref_supplemented, 2)
        self.assertEqual(result.supplemented_bytes, 2 * BLOCK)
        self.assertLessEqual(result.total_wire_bytes, QUOTA)
        self.assertEqual(
            result.total_wire_bytes,
            self.report.update_bytes + len(plan.request) + len(supplement),
        )

        # Interactive callback interface works as the live exchange mechanism.
        callback_result = md.apply_update_bytes(
            self.corrupt_bytes,
            self.update_bytes,
            supplement_provider=lambda request: md.build_supplement(
                self.old_bytes, request
            ),
        )
        self.assertEqual(callback_result.data, self.new_bytes)

        # Full file-based CLI two-phase exchange.
        request_path = Path(self.tmp.name) / "recovery.mddreq"
        supplement_path = Path(self.tmp.name) / "recovery.mddsup"
        restored_cli = Path(self.tmp.name) / "restored-corrupt-cli.dmp"

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_plan = md.main(
                ["plan", str(self.corrupt_old_path), str(self.update_path),
                 str(request_path)]
            )
            rc_sup = md.main(
                ["supplement", str(self.old_path), str(request_path),
                 str(supplement_path)]
            )
            rc_apply = md.main(
                [
                    "apply", str(self.corrupt_old_path), str(self.update_path),
                    str(restored_cli), "--supplement", str(supplement_path),
                ]
            )
        self.assertEqual((rc_plan, rc_sup, rc_apply), (0, 0, 0), buf.getvalue())
        self.assertEqual(restored_cli.read_bytes(), self.new_bytes)

    def test_03_truncated_update_is_update_error_and_later_health_works(self) -> None:
        truncated_cases = [
            self.update_bytes[:-1],
            self.update_bytes[:100],
            self.update_bytes[: len(self.update_bytes) // 2],
        ]
        for truncated in truncated_cases:
            with self.subTest(length=len(truncated)):
                with self.assertRaises(md.UpdateFormatError):
                    md.apply_update_bytes(self.old_bytes, truncated)

        bad_cli_update = Path(self.tmp.name) / "truncated.mddelta"
        bad_cli_update.write_bytes(self.update_bytes[:-50])
        bad_output = Path(self.tmp.name) / "bad-cli-output.dmp"
        bad_output.write_bytes(b"KEEP-ME")
        rc = md.main(
            ["apply", str(self.old_path), str(bad_cli_update), str(bad_output)]
        )
        self.assertEqual(rc, 3)
        self.assertEqual(bad_output.read_bytes(), b"KEEP-ME")

        # No global session/state: a healthy update in the same process works.
        healthy = md.apply_update_bytes(self.old_bytes, self.update_bytes)
        self.assertEqual(healthy.data, self.new_bytes)

        healthy_cli_output = Path(self.tmp.name) / "healthy-after-bad.dmp"
        rc = md.main(
            [
                "apply", str(self.old_path), str(self.update_path),
                str(healthy_cli_output),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(healthy_cli_output.read_bytes(), self.new_bytes)

    def test_04_out_of_bounds_declaration_is_update_error(self) -> None:
        parsed = md.parse_update(self.update_bytes)
        bad_ops = [
            md.Op(
                op_id=0,
                tag=md.REC_REF,
                dest=parsed.target_size + 1,
                length=BLOCK,
                va=COMMON_VA,
                digest=b"\x00" * 32,
            )
        ]
        bad_update = md.encode_update(
            parsed.target_size, parsed.target_sha, parsed.old_sha,
            parsed.block_size, bad_ops,
        )
        with self.assertRaises(md.UpdateFormatError) as ctx:
            md.parse_update(bad_update)
        self.assertIn("越界", str(ctx.exception))

        # A range that crosses the target end is also rejected.
        crossing = md.Op(
            op_id=0, tag=md.REC_DATA, dest=parsed.target_size - 10,
            length=64, va=0, digest=b"\x00" * 32, payload=b"\x00" * 64,
        )
        crossing_update = md.encode_update(
            parsed.target_size, parsed.target_sha, parsed.old_sha,
            parsed.block_size, [crossing],
        )
        with self.assertRaises(md.UpdateFormatError):
            md.parse_update(crossing_update)

    def test_05_unrelated_old_cannot_be_confirmed(self) -> None:
        with self.assertRaises(md.RecoveryImpossibleError):
            md.apply_update_bytes(self.other_old_path.read_bytes(), self.update_bytes)

        plan = md.plan_recovery(self.other_old_path.read_bytes(), self.update_bytes)
        self.assertEqual(plan.matched_refs, 0)
        self.assertEqual(len(plan.missing), 352)

        # The collector's old file cannot answer a request bound to this update.
        with self.assertRaises(md.RecoveryImpossibleError):
            md.build_supplement(self.other_old_path.read_bytes(), plan.request)

    def test_06_memory_list_stream_and_cross_segment_match(self) -> None:
        common_part_1 = deterministic_bytes(4 * KI, 0x1111)
        common_part_2 = deterministic_bytes(4 * KI, 0x2222)
        old_unique = deterministic_bytes(4 * KI, 0x3333)
        new_unique = deterministic_bytes(4 * KI, 0x4444)

        old_path = Path(self.tmp.name) / "list-old.dmp"
        new_path = Path(self.tmp.name) / "list-new.dmp"
        build_memory_list_dump(
            old_path,
            [
                (0x1000, common_part_1, 0x1000),
                (0x2000, common_part_2, 0x2000),
                (0x3000, old_unique, 0x3000),
            ],
        )
        build_memory_list_dump(
            new_path,
            [
                # Same VA range 0x1000..0x3000 is one segment at a new offset.
                (0x1000, common_part_1 + common_part_2, 0x4000),
                (0x4000, new_unique, 0x6000),
            ],
        )

        old_data = old_path.read_bytes()
        new_data = new_path.read_bytes()
        update = md.build_update(old_data, new_data, block_size=4 * KI)
        parsed = md.parse_update(update)
        refs = [op for op in parsed.ops if op.tag == md.REC_REF]
        self.assertEqual(sum(op.length for op in refs), 8 * KI)
        self.assertEqual(len(refs), 2)

        result = md.apply_update_bytes(old_data, update)
        self.assertEqual(result.data, new_data)

        mf = MinidumpFile.parse_bytes(result.data)
        self.assertIsNotNone(mf.memory_segments)
        self.assertEqual(
            [(s.start_virtual_address, s.size, s.start_file_address)
             for s in mf.memory_segments.memory_segments],
            [(0x1000, 8 * KI, 0x4000), (0x4000, 4 * KI, 0x6000)],
        )

    def test_07_cli_create_json_smoke(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = md.main(
                [
                    "--json", "create", str(self.old_path), str(self.new_path),
                    str(Path(self.tmp.name) / "cli-create.mddelta"),
                    "--block-size", str(BLOCK),
                ]
            )
        self.assertEqual(rc, 0, buf.getvalue())
        import json
        report = json.loads(buf.getvalue())
        self.assertEqual(report["ref_blocks"], 352)
        self.assertLessEqual(report["update_bytes"], QUOTA)


if __name__ == "__main__":
    unittest.main(verbosity=2)
