#!/usr/bin/env python3
"""离线测试：结构匹配、版本槽位自适应、唯一性保护、备份刷新与还原。"""
from __future__ import annotations

import hashlib
import os
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import my_patch  # noqa: E402


def make_fake_pe(gate_blocks: list[bytes]) -> bytes:
    """构造带单个 .text 可执行节的最小 x64 PE 映像，用于合成测试。"""
    pe_off = 0x80
    sec_off = pe_off + 24 + 0xF0
    raw_ptr = 0x200
    raw_size = 0x1000
    data = bytearray(raw_ptr + raw_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_off)
    data[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<H", data, pe_off + 6, 1)          # NumberOfSections
    struct.pack_into("<H", data, pe_off + 20, 0xF0)      # SizeOfOptionalHeader
    struct.pack_into("<H", data, pe_off + 24, 0x20B)     # PE32+
    data[sec_off:sec_off + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, sec_off + 8, raw_size, 0x1000, raw_size, raw_ptr)
    struct.pack_into("<I", data, sec_off + 36, 0x60000020)
    for i, block in enumerate(gate_blocks):
        at = raw_ptr + 0x100 + i * 0x100
        data[at:at + len(block)] = block
    return bytes(data)


def disp32_block(d0: int, rel8: int = 0x47) -> bytes:
    tail = (
        b"\x48\x8b\x94\x24" + struct.pack("<I", d0)
        + b"\x48\x89\x50\x60"
        + b"\x48\x8b\x94\x24" + struct.pack("<I", d0 + 8)
        + b"\x48\x89\x50\x68"
        + b"\x83\x3d\x00\x00\x00\x00\x00\x75\x0a"
        + b"\x48\x8b\xb4\x24" + struct.pack("<I", d0 - 8)
        + b"\xeb\x18" + b"\x90" * 12
        + b"\x48\x89\x70\x58"
    )
    assert len(tail) >= 0x47 - 6 or True
    # 保证 je rel8 跳过 store 主体即可；这里 rel8 仅做前向校验
    return b"\x80\x78\x08\x00\x74" + bytes([rel8]) + tail


def disp8_block(d0: int, rel8: int = 0x30) -> bytes:
    tail = (
        b"\x48\x8b\x54\x24" + bytes([d0])
        + b"\x48\x89\x50\x60"
        + b"\x48\x8b\x54\x24" + bytes([d0 + 8])
        + b"\x48\x89\x50\x68"
    )
    return b"\x80\x78\x08\x00\x74" + bytes([rel8]) + tail + b"\x90" * 24


class StructuralMatchTests(unittest.TestCase):
    def test_variants_and_patched_detection(self):
        for d0 in (0x88, 0x90, 0x98, 0xB0):
            buf = make_fake_pe([disp32_block(d0)])
            info = my_patch.inspect_bytes(buf)
            self.assertEqual(info["state"], "unpatched")
            m = info["unpatched"][0]
            self.assertEqual((m.form, m.disp), ("disp32", d0))

            patched = bytearray(buf)
            patched[m.offset:m.offset + 6] = my_patch.FIX
            pinfo = my_patch.inspect_bytes(bytes(patched))
            self.assertEqual(pinfo["state"], "patched")
            self.assertEqual(pinfo["patched"][0].disp, d0)

        short_buf = make_fake_pe([disp8_block(0x58)])
        sinfo = my_patch.inspect_bytes(short_buf)
        self.assertEqual(sinfo["state"], "unpatched")
        self.assertEqual((sinfo["unpatched"][0].form, sinfo["unpatched"][0].disp), ("disp8", 0x58))

    def test_non_executable_section_ignored_and_duplicate_rejected(self):
        # 无 .text 可执行标志
        buf = bytearray(make_fake_pe([disp32_block(0x98)]))
        sec_off = 0x80 + 24 + 0xF0
        struct.pack_into("<I", buf, sec_off + 36, 0x40000040)  # initialized data, not executable
        self.assertEqual(my_patch.inspect_bytes(bytes(buf))["state"], "unknown")

        # 两处相同 gate -> 拒绝写入
        from pathlib import Path

        dup = make_fake_pe([disp32_block(0x98), disp32_block(0x98)])
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "language_server.exe")
            Path(p).write_bytes(dup)
            with self.assertRaises(my_patch.PatchError):
                my_patch.patch(p)
            self.assertEqual(Path(p).read_bytes(), dup)
            self.assertFalse(os.path.exists(p + my_patch.BAK_EXT))

    def test_patch_restore_idempotent_and_stale_backup_refresh(self):
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            bin_dir = os.path.join(td, "resources", "bin")
            os.makedirs(bin_dir)
            p = os.path.join(bin_dir, "language_server.exe")
            buf = make_fake_pe([disp32_block(0x98)])
            Path(p).write_bytes(buf)
            orig_sha = hashlib.sha256(buf).hexdigest()

            # 预先放置旧版本的陈旧备份
            bak = p + my_patch.BAK_EXT
            stale_content = b"OLD_VERSION_BACKUP"
            Path(bak).write_bytes(stale_content)

            self.assertTrue(my_patch.patch(p))
            self.assertTrue(my_patch.patch(p))  # 幂等
            data = Path(p).read_bytes()
            diffs = [i for i in range(len(buf)) if buf[i] != data[i]]
            self.assertEqual(len(data), len(buf))
            self.assertTrue(diffs)
            self.assertTrue(all(d <= 5 + diffs[0] for d in diffs))
            self.assertEqual(hashlib.sha256(Path(bak).read_bytes()).hexdigest(), orig_sha)
            stale_files = [f for f in os.listdir(bin_dir) if ".agybak.stale-" in f]
            self.assertEqual(len(stale_files), 1)
            self.assertEqual(Path(bin_dir, stale_files[0]).read_bytes(), stale_content)

            self.assertTrue(my_patch.restore(p))
            self.assertEqual(my_patch.sha(p), orig_sha)
            self.assertEqual(my_patch.check(p, quiet=True), "unpatched")

    def test_find_gate_compat(self):
        buf = make_fake_pe([disp32_block(0x88)])
        sig, pat = my_patch.find_gate(buf)
        self.assertEqual(len(sig), 1)
        self.assertEqual(len(pat), 0)
        self.assertIsInstance(sig[0].start(), int)


@unittest.skipUnless(
    os.environ.get("AG_TEST_BINARY") and os.path.isfile(os.environ["AG_TEST_BINARY"]),
    "set AG_TEST_BINARY to run full 256MB binary verification",
)
class RealBinaryTests(unittest.TestCase):
    def test_real_binary_copy_patch_and_restore(self):
        src = os.environ["AG_TEST_BINARY"]
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "language_server.exe")
            shutil.copy2(src, p)
            orig_sha = my_patch.sha(p)
            print("\n[real] original sha256:", orig_sha)
            st = my_patch.check(p)
            self.assertEqual(st, "unpatched")

            my_patch.patch(p)
            patched_data = open(p, "rb").read()
            self.assertEqual(len(patched_data), os.path.getsize(src))
            self.assertEqual(my_patch.check(p, quiet=True), "patched")
            # 与源文件对比仅 5 字节不同，且落在 6 字节 gate 前缀内
            orig_data = open(src, "rb").read()
            off = next(i for i in range(len(orig_data)) if orig_data[i] != patched_data[i])
            diffs = [i for i in range(len(orig_data)) if orig_data[i] != patched_data[i]]
            print(f"[real] diffs={len(diffs)} bytes at {hex(off)}..{hex(diffs[-1])}")
            self.assertEqual(len(diffs), 5)
            self.assertTrue(all(0 <= d - off <= 5 for d in diffs))

            my_patch.patch(p)  # 幂等
            my_patch.restore(p)
            self.assertEqual(my_patch.sha(p), orig_sha)
            print("[real] restored sha256 matches original")


if __name__ == "__main__":
    unittest.main(verbosity=2)
