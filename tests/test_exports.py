"""Standalone exports share one client namespace, including on cache connections."""
import hashlib
import os
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path

from p9_testlib import DMDIR, P9Client, P9Error, ProxyProcess, Twrite, qid_bytes, u32, u64, wait_for


def qid(row):
    return qid_bytes(row["qid_type"], row["qid_version"], row["qid_path"])


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = self.tmp / "base"
        self.a = self.tmp / "volume:a"
        self.b = self.tmp / "volume-b"
        for folder in (self.root, self.a, self.b):
            folder.mkdir()
            (folder / "file").write_bytes(folder.name.encode())
        (self.root / "a").write_bytes(b"shadowed")
        self.named = ["--export", f"a:{self.a}", "--export", f"b:{self.b}"]

    def server(self, *args):
        return self.stack.enter_context(ProxyProcess(["--standalone", *args]))

    def client(self, server):
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", server.port)))
        client.version()
        return client

    def test_root_alias_listing_and_identity(self):
        ids = []
        for args in (["--root", self.root, *self.named],
                     [*self.named, "--export", f"/:{self.root}"]):
            client = self.client(self.server(*args))
            root = client.attach()
            self.assertEqual(qid(client.stat(1)), root)
            client.walk(1, 2, [])
            self.assertEqual(client.open(2)[:13], root)
            rows = list(client.readdir(2, 96))
            self.assertCountEqual([r["name"] for r in rows], ["a", "b", "file"])
            for fid, row in enumerate(rows, 3):
                name = row["name"]
                self.assertEqual(client.walk(1, fid, [name])[2:], qid(row))
                self.assertEqual(client.stat(fid), row)
                self.assertEqual(client.open(fid)[:13], qid(row))
                if name == "file":
                    self.assertEqual(client.read(fid, 0, 100), b"base")
                else:
                    self.assertTrue(row["mode"] & DMDIR)
            ids.append((root, {r["name"]: qid(r) for r in rows}))
        self.assertEqual(ids[0], ids[1])
        changed = self.client(self.server("--root", self.root, "--export", f"a:{self.b}",
                                          "--export", f"b:{self.a}"))
        self.assertNotEqual(changed.attach()[5:], ids[0][0][5:])

    def test_named_only_walks_and_confinement(self):
        (self.a / "sub").mkdir()
        (self.a / "sub" / "deep").mkdir()
        (self.a / "alias").symlink_to("sub/deep")
        (self.a / "local").symlink_to(self.a / "file")
        (self.a / "outside").symlink_to(self.b / "file")
        (self.tmp / "secret").write_bytes(b"private")
        client = self.client(self.server(*self.named))
        root = client.attach()
        self.assertEqual(client.stat(1)["mode"], DMDIR | 0o555)
        client.walk(1, 2, ["..", "."])
        self.assertEqual(client.open(2)[:13], root)
        self.assertCountEqual([r["name"] for r in client.readdir(2, 96)], ["a", "b"])
        client.walk(1, 3, ["a"])
        client.walk(3, 4, [])
        client.open(4)
        rows = {r["name"]: r for r in client.readdir(4, 96)}
        self.assertEqual(set(rows), {"file", "local", "sub", "alias"})
        self.assertEqual(qid(rows["local"]), qid(rows["file"]))
        self.assertEqual(client.walk(3, 7, ["alias", ".."])[-13:], qid(client.stat(3)))
        self.assertEqual(client.walk(3, 8, ["..", "b", "file"])[-13:], qid(client.stat(8)))
        with self.assertRaises(P9Error):
            client.walk(3, 5, ["outside"])
        with self.assertRaisesRegex(P9Error, "walked 1"):
            client.walk(3, 5, ["..", "secret"])
        with self.assertRaisesRegex(P9Error, "unknown fid"):
            client.stat(5)
        self.assertEqual(client.walk(3, 5, ["sub", "..", ".."])[-13:], root)
        client.walk(5, 5, ["b", "file"])
        client.walk(3, 6, ["local"])
        (self.a / "file").rename(self.a / "old")
        (self.a / "file").write_bytes(b"replacement")
        for fid, expected in ((5, b"volume-b"), (6, b"volume:a")):
            client.open(fid)
            self.assertEqual(client.read(fid, 0, 100), expected)

    def test_read_only_errors_match_linux_erofs(self):
        client = self.client(self.server(*self.named))
        client.attach()
        client.walk(1, 2, ["a", "file"])
        error = "^Rerror: Read-only file system$"
        for mode in (1, 2, 0x10, 0x40):
            with self.subTest(mode=mode), self.assertRaisesRegex(P9Error, error):
                client.open(2, mode)
        client.open(2)
        with self.assertRaisesRegex(P9Error, error):
            client.rpc(Twrite, u32(2) + u64(0) + u32(1) + b"x")
        self.assertEqual(client.read(2, 0, 100), b"volume:a")

    def test_export_identity_isolates_shared_inodes(self):
        client = self.client(self.server("--root", self.a, "--export", f"a:{self.a}",
                                         "--export", f"b:{self.a}"))
        client.attach()
        paths = set()
        for fid, names in enumerate((["file"], ["a", "file"], ["b", "file"]), 2):
            client.walk(1, fid, names)
            paths.add(client.stat(fid)["qid_path"])
            client.open(fid)
            self.assertEqual(client.read(fid, 0, 100), b"volume:a")
        self.assertEqual(len(paths), 3)

    def test_stamps_match_wire_listings(self):
        for base in ([], ["--root", self.root]):
            client = self.client(self.server(*base, *self.named))
            client.attach()
            for i, path in enumerate(("", "a", "b")):
                fid = 10 + i
                client.walk(1, fid, [path] if path else [])
                directory = client.open(fid)[:13]
                wire = client.read(fid, 0, 4096)
                stamp = 20 + i
                client.attach(stamp, aname=f"p9-proxy.dir-stamp.v2:0:{path}")
                client.open(stamp)
                self.assertEqual(client.read(stamp, 0, 32), hashlib.sha256(directory + wire).digest())

    def test_caching_proxy_uses_separate_fids_and_export_checksums(self):
        origin = self.server(*self.named)
        cache = self.tmp / "cache"
        (cache / "a").mkdir(parents=True)
        # A different mtime exercises the standalone block checksum attachment.
        (cache / "a" / "file").write_bytes(b"volume:a")
        os.utime(cache / "a" / "file", (1_600_000_000, 1_600_000_000))
        proxy = self.stack.enter_context(ProxyProcess(["--root", cache, f"127.0.0.1:{origin.port}"]))
        client = self.client(proxy)
        client.attach()
        client.walk(1, 2, [])
        client.open(2)
        self.assertCountEqual([r["name"] for r in client.readdir(2, 96)], ["a", "b"])
        for fid, name in ((3, "a"), (4, "b")):
            client.walk(1, fid, [name, "file"])
            client.open(fid)
        for fid, expected in ((3, b"volume:a"), (4, b"volume-b"), (3, b"volume:a")):
            self.assertEqual(client.read(fid, 0, 100), expected)
        self.assertTrue(wait_for(lambda: proxy.stats()["imported_files"] == "1"))
        self.assertEqual((cache / "a" / "file").stat().st_mtime_ns, int((self.a / "file").stat().st_mtime) * 10**9)
        proxy.wait_cache_writes()
        self.assertEqual((cache / "a" / "file").read_bytes(), b"volume:a")
        self.assertEqual((cache / "b" / "file").read_bytes(), b"volume-b")

    def test_invalid_exports_fail_at_startup(self):
        invalid = [["--export", f"a:{self.a}"], ["--standalone"],
                   ["--standalone", "--root", self.root, "--export", f"/:{self.a}"],
                   ["--standalone", *self.named, "--export", f"a:{self.b}"]]
        for spec in ("no-colon", ":", f":{self.a}", "a:", f".:{self.a}", f"..:{self.a}",
                     f"a/b:{self.a}", f"/a:{self.a}",
                     f"a:{self.tmp / 'missing'}", f"a:{self.a / 'file'}"):
            invalid.append(["--standalone", "--export", spec])
        for args in invalid:
            with self.subTest(args=args):
                result = subprocess.run(["./p9-proxy", "-p", "0", *args], input=b"quit\n",
                                        cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=3)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"listening on", result.stderr)
