import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch

from p9_testlib import P9Client, ProxyProcess, Rwrite, Twrite, u32, u64, wait_for
from test_cache_channels import FileServer


@unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        gate = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = gate / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim)], check=True)
        self.root = gate / "root"
        self.root.mkdir()
        self.public = self.root / "download"
        self.target = self.stack.enter_context(FileServer({"download": b"old", "cold": b"abcd"}, latency_ms=0))
        self.args = ["--root", str(self.root), "--readahead", "0", "--metadata-readahead", "0",
                     "--no-lookup-cache", f"127.0.0.1:{self.target.port}"]
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate), P9_TEST_PUBLISHED="download"):
            self.proxy = self.stack.enter_context(ProxyProcess(self.args))
        self.client = self.connect(self.proxy)
        self.arm = gate / "publish"
        self.arm.touch()
        self.addCleanup(self.arm.unlink, missing_ok=True)
        self.assertEqual(self.client.read(2, 0, 3), b"old")
        self.assertTrue(wait_for((gate / "held").exists))
        self.assertEqual(self.public.read_bytes(), b"old")
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("SELECT staged FROM files WHERE path='download'").fetchone(), (1,))

    def connect(self, proxy):
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", proxy.port, timeout=2)))
        client.version()
        client.attach()
        for fid, name, mode in [(2, "download", 0), (3, "cold", 0), (4, "download", 1)]:
            client.walk(1, fid, [name])
            client.open(fid, mode)
        return client

    def write(self):
        self.assertEqual(self.client.rpc(Twrite, u32(4) + u64(0) + u32(3) + b"new"), (Rwrite, u32(3)))

    def test_cold_read_and_invalidation_continue_during_publication_sync(self):
        self.assertEqual(self.client.read(3, 0, 2), b"ab")
        self.write()
        self.assertFalse(self.public.exists())
        self.arm.unlink()
        self.proxy.wait_cache_writes()
        self.assertFalse(self.public.exists())
        self.assertEqual(self.client.read(2, 0, 3), b"new")
        self.proxy.wait_cache_writes()
        self.assertEqual(self.public.read_bytes(), b"new")

    def test_invalidation_preserves_a_replaced_public_name(self):
        other = self.root / "other"
        other.write_bytes(b"mine")
        other.replace(self.public)
        self.write()
        self.arm.unlink()
        self.proxy.wait_cache_writes()
        self.assertEqual(self.public.read_bytes(), b"mine")
        self.assertEqual(self.client.read(2, 0, 3), b"new")

    def test_changes_during_sync_require_block_verification(self):
        before = self.public.stat()
        self.public.write_bytes(b"bad")
        os.utime(self.public, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.arm.unlink()
        self.proxy.wait_cache_writes()
        self.assertEqual(self.client.read(2, 0, 3), b"old")
        self.assertEqual(self.target.read_count("download"), 2)

    def test_restart_checks_bytes_when_killed_during_publication_sync(self):
        self.proxy.proc.kill()
        self.proxy.proc.wait(5)
        self.arm.unlink()
        proxy = self.stack.enter_context(ProxyProcess(self.args))
        reader = self.connect(proxy)
        self.assertEqual(reader.read(2, 0, 3), b"old")
        self.assertEqual(proxy.stats()["block_checks"], "1")
        self.assertEqual(self.target.read_count("download"), 1)
