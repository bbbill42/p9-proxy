import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from unittest.mock import patch

from p9_testlib import (
    MockNode, P9Client, P9Error, ProxyProcess, Rclunk, Rerror, Rflush, Ropen, Rread, Rstat, Rwalk, StandaloneLink,
    Tattach, Tclunk, Tflush, Topen, Tread, Tstat, Twalk, frame, parse_rstat, qid_bytes, read_string, recv_frame,
    s9, send_frame, stat_wire, u16, u32, u64, wait_for,
)
from test_cache_channels import GateServer


class HeldOrigin(StandaloneLink):
    def __init__(self, port):
        super().__init__(port, latency_ms=0)
        self.release = threading.Event()
        self.release.set()
        self.checking = threading.Event()

    def _send_response(self, conn, *args):
        if not self.release.is_set():
            self.checking.set()
            self.release.wait(5)
        super()._send_response(conn, *args)


class HeldParent(StandaloneLink):
    """Let file lookups proceed while a directory page is on the wire."""
    def __init__(self, port):
        super().__init__(port, latency_ms=0)
        self.captured = threading.Event()
        self.release = threading.Event()

    def _send_response(self, conn, kind, tag, payload, response):
        if kind == Tread and not self.release.is_set():
            self.captured.set()
            self.release.wait(5)
        super()._send_response(conn, kind, tag, payload, response)


class SqliteMetadataTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))

    def origin(self, files, **options):
        target = self.stack.enter_context(GateServer(files, latency_ms=0, **options))
        target.hold = None
        return target

    def proxy(self, target, *options):
        return ProxyProcess(["--root", str(self.root), "--readahead", "0", *options,
                             f"127.0.0.1:{target.port}"])

    def direct_proxy(self, target):
        # Exercise the direct, unlisted path. This window allows ordinary
        # reads and the lookup pipeline but cannot hold a maximum-size stat.
        return self.proxy(target, "--metadata-readahead", "8kb")

    @contextmanager
    def client(self, proxy, user="u", tree=""):
        with closing(P9Client("127.0.0.1", proxy.port, timeout=2)) as client:
            client.version()
            client.attach(uname=user, aname=tree)
            yield client

    def directory(self, client, parent=1, count=8000):
        client.walk(parent, 2, [])
        client.open(2)
        try:
            return {row["name"]: row for row in client.readdir(2, count, fill_buffer=True)}
        finally:
            client.rpc(Tclunk, u32(2))

    def stats(self, proxy):
        return proxy.stats()

    def wait_for_listing(self, path):
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertTrue(wait_for(lambda: db.execute(
                "SELECT 1 FROM metadata WHERE path=? AND kind=1", (path,)).fetchone()))

    def gated_proxy(self, origin, *options):
        gate = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = gate / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-DP9_TEST_SQLITE", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim), "-ldl"], check=True)
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            return gate, self.stack.enter_context(self.proxy(origin, *options))

    @contextmanager
    def held_directory_open(self, depth):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ("slow", "fast"):
            (export / name).mkdir()
            (export / name / name).touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", export]))
        gate, proxy = self.gated_proxy(origin, "--metadata-depth", str(depth))
        reader = self.stack.enter_context(self.client(proxy))
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            for fid, name in enumerate(("slow", "fast"), 3):
                reader.walk(1, fid, [name])
                self.assertEqual(set(self.directory(reader, fid)), {name})
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT 1 FROM metadata WHERE path=? AND kind=1 AND checked AND opened>0", (name,)).fetchone()))
                reader.walk(fid, fid + 10, [])
        before = int(proxy.stats()["directory_open_cache_hits"])
        (gate / "proofs").touch()
        try:
            send_frame(reader.sock, Topen, 100, u32(13) + b"\0")
            self.assertTrue(wait_for((gate / "held").exists))
            yield reader, proxy, before
        finally:
            (gate / "proofs").unlink()

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux SQLite fault-injection shim")
    def test_cached_opens_overlap_on_distinct_fids_and_order_same_fid_requests(self):
        with self.held_directory_open(2) as (reader, proxy, before):
            send_frame(reader.sock, Tclunk, 101, u32(13))
            reader.open(14)
            self.assertEqual([r["name"] for r in reader.readdir(14, 8000)], ["fast"])
            self.assertEqual(int(proxy.stats()["directory_open_cache_hits"]), before + 1)
        self.assertEqual(recv_frame(reader.sock)[:2], (Ropen, 100))
        self.assertEqual(recv_frame(reader.sock)[:2], (Rclunk, 101))
        self.assertEqual(int(proxy.stats()["directory_open_cache_hits"]), before + 2)

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux SQLite fault-injection shim")
    def test_flush_queued_and_running_cached_opens_allows_immediate_reuse(self):
        with self.held_directory_open(1) as (reader, proxy, before):
            send_frame(reader.sock, Topen, 101, u32(14) + b"\0")
            self.assertEqual(reader.rpc(Tflush, u16(101))[0], Rflush)
            send_frame(reader.sock, Tclunk, 102, u32(13))
            self.assertEqual(reader.rpc(Tflush, u16(100))[0], Rflush)
            self.assertEqual(recv_frame(reader.sock)[:2], (Rclunk, 102))
            reader.walk(4, 13, [])
            send_frame(reader.sock, Topen, 100, u32(13) + b"\0")
        self.assertEqual(recv_frame(reader.sock)[:2], (Ropen, 100))
        self.assertEqual([r["name"] for r in reader.readdir(13, 8000)], ["fast"])
        reader.open(14)
        self.assertEqual(int(proxy.stats()["directory_open_cache_hits"]), before + 2)

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux SQLite fault-injection shim")
    def test_stalled_range_snapshot_allows_other_reads_and_invalidation(self):
        origin = self.origin({"slow": b"old", "fast": b"xyz"})
        gate, proxy = self.gated_proxy(origin)
        slow, fast = (self.stack.enter_context(self.client(proxy)) for _ in range(2))
        for reader, name in ((slow, "slow"), (fast, "fast")):
            reader.walk(1, 2, [name])
            reader.open(2)
            self.assertEqual(reader.read(2, 0, 3), origin.files[name].data)
            proxy.wait_cache_writes()
            reader.rpc(Tclunk, u32(2))
            reader.walk(1, 2, [name])
            reader.open(2)
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            file_id, = db.execute("SELECT id FROM files WHERE path='slow'").fetchone()
        self.assertTrue((self.root / "slow").exists())
        arm = gate / f"range-{file_id}"
        arm.touch()
        try:
            send_frame(slow.sock, Tread, 100, u32(2) + u64(0) + u32(3))
            self.assertTrue(wait_for((gate / "held").exists))
            self.assertEqual(fast.read(2, 0, 3), b"xyz")
            self.assertEqual(origin.read_count("fast"), 1)
            origin.files["slow"].data = b"new"
            proxy.proc.stdin.write("invalidate slow\n")
            proxy.proc.stdin.flush()
            self.assertTrue(wait_for(lambda: not (self.root / "slow").exists()))
        finally:
            arm.unlink()
        self.assertEqual(recv_frame(slow.sock), (Rread, 100, u32(3) + b"new"))

    def test_live_listing_supplies_expired_child_walk_and_stat_while_its_commit_waits(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "library").mkdir()
        (export / "library/first").touch()
        (export / "library/second").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(origin, "--stat-expiry", "1s") as proxy, self.client(proxy) as reader:
            reader.walk(1, 4, ["library"])
            index = self.root / ".p9-proxy-meta/index.sqlite"
            with closing(sqlite3.connect(index)) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    listed = self.directory(reader, 4)
                    self.assertEqual(set(listed), {"first", "second"})
                    time.sleep(1.05)
                    self.assertIsNone(db.execute(
                        "SELECT 1 FROM metadata WHERE path='library' AND kind=1").fetchone())
                    before = proxy.stats()
                    self.assertEqual(self.directory(reader, 4), listed)
                    reader.walk(4, 5, ["first"])
                    self.assertEqual(reader.stat(5), listed["first"])
                    after = proxy.stats()
                    self.assertEqual(after["upstream_walks"], before["upstream_walks"])
                    self.assertGreater(int(after["directory_open_cache_hits"]), int(before["directory_open_cache_hits"]))
                    self.assertGreater(int(after["listing_stat_hits"]), int(before["listing_stat_hits"]))
                finally:
                    db.rollback()
            self.wait_for_listing("library")

    def test_checked_cached_names_on_a_fresh_attachment_overtake_the_stamp_commit(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ("first", "second", "third", "fourth"):
            (export / name).mkdir()
        for name in ("one", "two", "three"):
            (export / "first" / name).touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(origin, "--metadata-depth", "1") as proxy:
            with self.client(proxy) as seed:
                listed = self.directory(seed)
                self.wait_for_listing("")
                seed.walk(1, 4, ["first"])
                nested = self.directory(seed, 4)
                self.wait_for_listing("first")
            index = self.root / ".p9-proxy-meta/index.sqlite"
            with closing(sqlite3.connect(index)) as db, self.client(proxy) as reader, self.client(proxy) as other:
                db.execute("UPDATE metadata SET observed=1, opened=1")
                db.execute("UPDATE walk_proofs SET observed=1")
                db.commit()
                db.execute("BEGIN IMMEDIATE")
                try:
                    reader.walk(1, 3, ["first"])
                    self.assertEqual(reader.stat(3), listed["first"])
                    reader.rpc(Tclunk, u32(3))

                    def publishing_stamp(path):
                        proxy.proc.stdin.write("list active\n")
                        proxy.proc.stdin.flush()
                        _, count = proxy.proc.stdout.readline().split()
                        jobs = [proxy.proc.stdout.readline().strip() for _ in range(int(count))]
                        return any(job.startswith(("directory cache write ", "directory stamp queued "))
                                   and job.endswith(f" {path}") for job in jobs)

                    self.assertTrue(wait_for(lambda: publishing_stamp("/"), timeout=2))
                    self.assertEqual(db.execute("SELECT observed FROM metadata WHERE kind=1 AND path=''").fetchone(), (1,))
                    before = int(proxy.stats()["upstream_walks"])
                    for name in ("second", "third", "fourth"):
                        reader.walk(1, 3, [name])
                        self.assertEqual(reader.stat(3), listed[name])
                        reader.rpc(Tclunk, u32(3))
                    self.assertEqual(int(proxy.stats()["upstream_walks"]), before)
                    other.walk(1, 3, ["second"])
                    self.assertEqual(other.stat(3), listed["second"])
                    self.assertEqual(int(proxy.stats()["upstream_walks"]), before + 1)
                    with self.assertRaisesRegex(P9Error, "walk failed"):
                        reader.walk(1, 3, ["missing"])
                    self.assertEqual(int(proxy.stats()["upstream_walks"]), before + 2)

                    # Even the only scanner can finish the nested stamp
                    # while the first directory's commit is waiting.
                    reader.walk(1, 4, ["first"])
                    reader.walk(4, 5, ["one"])
                    self.assertEqual(reader.stat(5), nested["one"])
                    reader.rpc(Tclunk, u32(5))
                    self.assertTrue(wait_for(lambda: publishing_stamp("first"), timeout=2))
                    self.assertEqual(db.execute("SELECT observed FROM metadata WHERE kind=1 AND path='first'").fetchone(), (1,))
                    before = int(proxy.stats()["upstream_walks"])
                    for name in ("two", "three"):
                        reader.walk(4, 5, [name])
                        self.assertEqual(reader.stat(5), nested[name])
                        reader.rpc(Tclunk, u32(5))
                    self.assertEqual(int(proxy.stats()["upstream_walks"]), before)
                finally:
                    db.rollback()
                self.assertTrue(wait_for(lambda: int(proxy.stats()["metadata_stamp_hits"]) >= 2))

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_warm_browsing_overtakes_mirror_locks_and_wal_sync_on_same_mount(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "library").mkdir()
        (export / "library/album").mkdir()
        (export / "library/album/track").write_bytes(b"song")
        (export / "stream").write_bytes(b"abcdefghijklmnop")
        gate = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = gate / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim)], check=True)
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.stack.enter_context(self.proxy(origin))
        with self.client(proxy) as reader:
            def browse():
                reader.walk(1, 4, ["library"])
                self.assertEqual(set(self.directory(reader, 4)), {"album"})
                reader.walk(4, 5, ["album"])
                self.assertEqual(reader.stat(5)["name"], "album")
                self.assertEqual(set(self.directory(reader, 5)), {"track"})
                reader.rpc(Tclunk, u32(5))
                reader.rpc(Tclunk, u32(4))

            self.directory(reader)
            browse()
            reader.walk(1, 6, ["stream"])
            reader.open(6)
            self.assertEqual(reader.read(6, 0, 4), b"abcd")
            proxy.wait_cache_writes()
            for op, offset, expected in [("read", 0, b"abcd"), ("write", 4, b"efgh"), ("wal", 8, b"ijkl")]:
                with self.subTest(operation=op):
                    (gate / "held").unlink(missing_ok=True)
                    (gate / op).touch()
                    try:
                        send_frame(reader.sock, Tread, 30000, u32(6) + u64(offset) + u32(4))
                        self.assertTrue(wait_for((gate / "held").exists))
                        if op != "read":
                            self.assertEqual(recv_frame(reader.sock), (Rread, 30000, u32(4) + expected))
                        browse()
                    finally:
                        (gate / op).unlink()
                    if op == "read":
                        self.assertEqual(recv_frame(reader.sock), (Rread, 30000, u32(4) + expected))
                    proxy.wait_cache_writes()

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_cached_file_read_overtakes_background_directory_commit(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "library").mkdir()
        (export / "library/track").touch()
        content = b"already cached"
        (export / "stream").write_bytes(content)
        (export / "unlisted/newdir").mkdir(parents=True)
        (export / "unlisted/otherdir").mkdir()
        gate = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = gate / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim)], check=True)
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.stack.enter_context(self.proxy(origin))
        with self.client(proxy) as reader:
            self.directory(reader)
            reader.walk(1, 3, ["library"])
            self.assertEqual(set(self.directory(reader, 3)), {"track"})
            reader.walk(1, 6, ["stream"])
            reader.open(6)
            self.assertEqual(reader.read(6, 0, len(content)), content)
            proxy.wait_cache_writes()
            reader.rpc(Tclunk, u32(6))
            # This open has no pinned local descriptor yet.
            reader.walk(1, 6, ["stream"])
            reader.open(6)
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                db.execute("UPDATE metadata SET observed=1 WHERE path='library' AND kind=1")
                db.commit()
            before = self.stats(proxy)
            (gate / "wal").touch()
            try:
                self.assertEqual(set(self.directory(reader, 3)), {"track"})
                self.assertTrue(wait_for((gate / "held").exists))
                proxy.proc.stdin.write("list active\n")
                proxy.proc.stdin.flush()
                _, count = proxy.proc.stdout.readline().split()
                jobs = [proxy.proc.stdout.readline().strip() for _ in range(int(count))]
                holders = [job for job in jobs if job.startswith("SQLite writer (")]
                self.assertEqual(len(holders), 1, jobs)
                self.assertRegex(holders[0], r"^SQLite writer \(confirm directory\)\s+\d+ms\s+library$")
                reader.walk(1, 8, ["unlisted", "newdir"])
                self.assertEqual(reader.stat(8)["name"], "newdir")
                # The origin grants both opens while unrelated SQLite
                # work is held. Neither reply should need the writer.
                reader.open(8)
                reader.walk(1, 10, ["stream"])
                reader.open(10)
                self.assertTrue((gate / "wal").exists())
                # File managers issue a series of misses, often reusing the
                # same tag and destination fid after each reply.
                for name in (".hidden", "series.xml", "cover.jpg"):
                    with self.assertRaisesRegex(P9Error, "walk failed"):
                        reader.walk(3, 7, [name])
                self.assertEqual(int(self.stats(proxy)["upstream_walk_failures"]),
                                 int(before["upstream_walk_failures"]) + 3)
                reader.walk(1, 9, ["unlisted", "otherdir"])
                self.assertEqual(reader.stat(9)["name"], "otherdir")
                self.assertEqual(reader.read(6, 0, len(content)), content)
                self.assertEqual(reader.read(10, 0, len(content)), content)
                after = self.stats(proxy)
                self.assertEqual(after["bytes_read_from_server"], before["bytes_read_from_server"])
                self.assertEqual(int(after["local_file_opens"]) - int(before["local_file_opens"]), 2)
            finally:
                (gate / "wal").unlink()
            self.assertTrue(wait_for(lambda: int(self.stats(proxy)["metadata_stamp_hits"]) >
                                    int(before["metadata_stamp_hits"])))
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT 1 FROM metadata WHERE path='unlisted/newdir' AND kind=0").fetchone()))

    def test_replaced_walk_leaves_other_cached_stats_responsive(self):
        target = self.origin({"changing": MockNode(b"old", path_id=41), "other": b"sibling"})
        with self.proxy(target, "--no-lookup-cache") as proxy, self.client(proxy) as reader:
            root = reader.stat(1)
            reader.walk(1, 2, ["changing"])
            self.assertEqual(reader.stat(2)["qid_path"], 41)
            reader.rpc(Tclunk, u32(2))
            target.files["changing"] = MockNode(b"replacement", path_id=42)

            def invalidation_active():
                proxy.proc.stdin.write("list active\n")
                proxy.proc.stdin.flush()
                _, count = proxy.proc.stdout.readline().split()
                jobs = [proxy.proc.stdout.readline() for _ in range(int(count))]
                return any("metadata invalidation" in job and job.rstrip().endswith("changing") for job in jobs)

            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    send_frame(reader.sock, Twalk, 30000, u32(1) + u32(2) + u16(1) + s9("changing"))
                    self.assertEqual(recv_frame(reader.sock)[:2], (Rwalk, 30000))
                    self.assertTrue(wait_for(invalidation_active))
                    reader.walk(1, 3, ["other"])
                    self.assertEqual(reader.stat(1), root)
                finally:
                    db.rollback()
            self.assertEqual(reader.stat(2)["qid_path"], 42)

    def test_direct_file_prefetches_one_parent_without_waiting_or_recursing(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        album = export / "music" / "album"
        (album / "extras").mkdir(parents=True)
        for i in range(3):
            (album / str(i)).write_bytes(b"x" * (i + 1))
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldParent(origin.port))
        with self.proxy(link) as proxy, self.client(proxy) as reader, \
                closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            reader.walk(1, 3, ["music", "album"])
            self.assertEqual(reader.stat(3)["name"], "album")
            self.assertEqual(proxy.stats()["metadata_probes"], "0")
            try:
                reader.walk(3, 4, ["0"])
                self.assertTrue(link.captured.wait(1))
                self.assertEqual(reader.stat(4)["length"], 1)
                reader.rpc(Tclunk, u32(4))
                # A newer, matching foreground stat must not discard the
                # entire parent when the replies straddle a clock tick.
                started = int(time.time())
                self.assertTrue(wait_for(lambda: int(time.time()) > started))
                reader.walk(3, 4, ["1"])
                self.assertEqual(reader.stat(4)["length"], 2)
                reader.rpc(Tclunk, u32(4))
                self.assertEqual(db.execute("SELECT count(*) FROM metadata WHERE kind=1").fetchone(), (0,))
            finally:
                link.release.set()
            self.assertTrue(wait_for(lambda: db.execute(
                "SELECT path FROM metadata WHERE kind=1 AND checked=1").fetchall() == [("music/album",)]))
            self.assertEqual(db.execute("SELECT count(*) FROM metadata WHERE listed=1").fetchone(), (4,))
            self.assertEqual(proxy.stats()["metadata_probes"], "1")
            before = link.requests.copy()
            reader.walk(1, 4, ["music", "album", "2"])
            self.assertEqual(reader.stat(4)["length"], 3)
            reader.rpc(Tclunk, u32(4))
            self.assertEqual(link.requests[Twalk], before[Twalk])
            self.assertEqual(link.requests[Tstat], before[Tstat])
            self.assertEqual(set(self.directory(reader, 3)), {"0", "1", "2", "extras"})
            self.assertEqual(link.requests[Topen], before[Topen])
            self.assertEqual(link.requests[Tread], before[Tread])
            self.assertEqual(proxy.stats()["directory_open_cache_hits"], "1")

    def test_cold_child_of_virtual_directory_starts_parent_scan_while_walk_is_pending(self):
        leaf_sent = threading.Event()
        release = threading.Event()

        class HoldLeaf(StandaloneLink):
            def _send_response(self, conn, kind, tag, payload, response):
                if kind == Twalk and payload.endswith(s9("first")):
                    leaf_sent.set()
                    release.wait(5)
                super()._send_response(conn, kind, tag, payload, response)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "music" / "album"
        folder.mkdir(parents=True)
        (folder / "first").write_bytes(b"one")
        (folder / "second").write_bytes(b"two")
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HoldLeaf(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader, \
                closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            reader.walk(1, 3, ["music", "album"])
            reader.stat(3)
            reader.rpc(Tclunk, u32(3))
            before = link.requests[Twalk]
            reader.walk(1, 3, ["music", "album"])
            self.assertEqual(link.requests[Twalk], before)
            try:
                send_frame(reader.sock, Twalk, 100, u32(3) + u32(4) + u16(1) + s9("first"))
                self.assertTrue(leaf_sent.wait(1))
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT path FROM metadata WHERE kind=1 AND checked=1").fetchall() == [("music/album",)]))
                before = int(proxy.stats()["upstream_walks"])
                reader.walk(3, 5, ["second"])
                self.assertEqual(reader.stat(5)["length"], 3)
                self.assertEqual(int(proxy.stats()["upstream_walks"]), before)
            finally:
                release.set()
            self.assertEqual(recv_frame(reader.sock)[:2], (Rwalk, 100))

    def test_speculative_parent_does_not_replace_a_newer_conflicting_stat(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "first").touch()
        (export / "second").write_bytes(b"old")
        (export / "other").mkdir()
        (export / "other" / "file").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldParent(origin.port))
        with self.proxy(link, "--metadata-depth", "1") as proxy, self.client(proxy) as reader, \
                closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            try:
                reader.walk(1, 3, ["first"])
                self.assertTrue(link.captured.wait(1))
                (export / "second").write_bytes(b"changed")
                reader.walk(1, 4, ["second"])
                self.assertEqual(reader.stat(4)["length"], 7)
            finally:
                link.release.set()
            # The only scanner must finish the root job before this one.
            reader.walk(1, 5, ["other", "file"])
            self.assertTrue(wait_for(lambda: db.execute(
                "SELECT 1 FROM metadata WHERE kind=1 AND path='other'").fetchone()))
            self.assertIsNone(db.execute("SELECT 1 FROM metadata WHERE kind=1 AND path=''").fetchone())
            self.assertEqual(db.execute("SELECT size,listed FROM metadata WHERE path='second'").fetchone(), (7, 0))

    def test_denied_parent_scan_preserves_individual_file_access(self):
        class Denied(StandaloneLink):
            def _handle(self, kind, tag, payload, fids):
                if kind == Topen:
                    return frame(Rerror, tag, s9("listing denied"))
                return super()._handle(kind, tag, payload, fids)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "file").write_bytes(b"data")
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(Denied(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            reader.walk(1, 3, ["file"])
            self.assertEqual(reader.stat(3)["length"], 4)
            reader.rpc(Tclunk, u32(3))
            self.assertTrue(wait_for(lambda: proxy.stats()["metadata_probe_errors"] == "1"))
            before = link.requests.copy()
            reader.walk(1, 3, ["file"])
            self.assertEqual(reader.stat(3)["length"], 4)
            self.assertEqual(link.requests[Twalk], before[Twalk])
            self.assertEqual(link.requests[Tstat], before[Tstat])
            self.assertEqual(link.requests[Tread], 0)

    def test_direct_component_lookups_reuse_stats_only_on_the_same_attachment(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        path = ["Drama", "Detective", "Series", "episode.mkv"]
        movie = export.joinpath(*path)
        movie.parent.mkdir(parents=True)
        movie.write_bytes(b"video")
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldOrigin(origin.port))
        with self.direct_proxy(link) as proxy, self.client(proxy) as reader:
            def visit(size=5):
                for fid, name in enumerate(path, 1):
                    reader.walk(fid, fid + 1, [name])
                    row = reader.stat(fid + 1)
                    self.assertEqual(row["name"], name)
                    if fid == len(path):
                        self.assertEqual(row["length"], size)
                for fid in reversed(range(2, len(path) + 2)):
                    reader.rpc(Tclunk, u32(fid))

            # Dolphin can ask for details one component at a time without
            # reading any of the intervening directories.
            visit()
            before = link.requests.copy()
            visit()
            for kind in (Twalk, Tstat, Tclunk):
                self.assertEqual(link.requests[kind], before[kind])

            reader.attach(10)
            walks = int(proxy.stats()["upstream_walks"])
            reader.walk(10, 11, [path[0]])
            self.assertEqual(int(proxy.stats()["upstream_walks"]), walks + 1)

            movie.write_bytes(b"changed")
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                db.execute("UPDATE walk_proofs SET observed=1")
                db.execute("UPDATE metadata SET observed=1")
                db.commit()
            link.release.clear()
            try:
                visit()
                self.assertTrue(link.checking.wait(1))
            finally:
                link.release.set()
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT size FROM metadata WHERE kind=0 AND path=?", ("/".join(path),)).fetchone() == (7,)))
            visit(size=7)

    def test_cold_walk_pipelines_stat_and_clunk_before_any_reply(self):
        batch, release_walk, release_stat, release_clunk = (threading.Event() for _ in range(4))
        sent = []

        class HoldBatch(StandaloneLink):
            temporary = None

            def _handle(self, kind, tag, payload, fids):
                if kind == Twalk and payload.endswith(s9("movie")):
                    self.temporary = payload[4:8]
                    sent.append((kind, tag))
                elif kind in (Tstat, Tclunk) and payload == self.temporary:
                    sent.append((kind, tag))
                    if kind == Tclunk:
                        batch.set()
                return super()._handle(kind, tag, payload, fids)

            def _send_response(self, conn, kind, tag, payload, response):
                if (kind, tag) in sent:
                    {Twalk: release_walk, Tstat: release_stat, Tclunk: release_clunk}[kind].wait(5)
                super()._send_response(conn, kind, tag, payload, response)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "series").mkdir()
        (export / "series/movie").write_bytes(b"video")
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HoldBatch(origin.port, latency_ms=1))
        with self.direct_proxy(link) as proxy, self.client(proxy) as reader:
            self.directory(reader)
            reader.walk(1, 3, ["series"])
            try:
                send_frame(reader.sock, Twalk, 100, u32(3) + u32(4) + u16(1) + s9("movie"))
                self.assertTrue(batch.wait(1))
                self.assertEqual([kind for kind, tag in sent], [Twalk, Tstat, Tclunk])
                self.assertEqual(len({tag for kind, tag in sent}), 3)
                self.assertNotIn(link.temporary, (u32(1), u32(3), u32(4)))
                before = link.requests.copy()
                release_walk.set()
                self.assertEqual(recv_frame(reader.sock)[:2], (Rwalk, 100))
                # Cancel a client stat that shares the private stat's tag.
                # A second request can still use that in-flight result.
                tag = sent[1][1]
                send_frame(reader.sock, Tstat, tag, u32(4))
                self.assertEqual(reader.rpc(Tflush, u16(tag)), (Rflush, b""))
                send_frame(reader.sock, Tstat, tag, u32(4))
                with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                    db.execute("BEGIN IMMEDIATE")
                    try:
                        release_stat.set()
                        kind, received, payload = recv_frame(reader.sock)
                        self.assertEqual((kind, received), (Rstat, tag))
                        self.assertEqual(parse_rstat(payload)["length"], 5)
                        self.assertEqual(reader.stat(4)["name"], "movie")
                        reader.rpc(Tclunk, u32(4))
                        reader.walk(3, 4, ["movie"])
                        self.assertEqual(reader.stat(4)["name"], "movie")
                        reader.rpc(Tclunk, u32(4))
                        self.assertEqual(link.requests, before)
                    finally:
                        db.rollback()
                    self.assertTrue(wait_for(lambda: db.execute(
                        "SELECT 1 FROM metadata WHERE path='series/movie' AND kind=0").fetchone()))
            finally:
                release_walk.set()
                release_stat.set()
                release_clunk.set()

    def test_bad_prefetched_stat_falls_back_without_publishing_wrong_details(self):
        class BadStat(StandaloneLink):
            fault = None

            def _handle(self, kind, tag, payload, fids):
                response = super()._handle(kind, tag, payload, fids)
                if kind != Tstat or not self.fault:
                    return response
                fault, self.fault = self.fault, None
                if fault == "error":
                    return frame(Rerror, tag, s9("stat unavailable"))
                row = parse_rstat(response[7:])
                name = "wrong" if fault == "name" else row["name"]
                version = row["qid_version"] ^ int(fault == "version")
                bad = stat_wire(name, row["qid_type"], version, row["qid_path"], row["mode"], row["mtime"], 999)
                return frame(Rstat, tag, u16(len(bad)) + bad)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "series").mkdir()
        faults = ["error", "name", "version"]
        for name in faults:
            (export / "series" / name).write_bytes(b"video")
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(BadStat(origin.port, latency_ms=0))
        with self.direct_proxy(link) as proxy, self.client(proxy) as reader:
            self.directory(reader)
            for fault in faults:
                with self.subTest(fault=fault):
                    before = link.requests[Tstat]
                    link.fault = fault
                    reader.walk(1, 4, ["series", fault])
                    row = reader.stat(4)
                    self.assertEqual((row["name"], row["length"]), (fault, 5))
                    self.assertEqual(link.requests[Tstat], before + 2)
                    reader.rpc(Tclunk, u32(4))

    def test_new_child_of_cached_path_uses_one_walk_and_returns_only_the_child_qid(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media" / "series"
        folder.mkdir(parents=True)
        movie = folder / "movie"
        movie.write_bytes(b"video")
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(StandaloneLink(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            reader.walk(1, 3, ["media", "series"])
            reader.stat(3)
            reader.rpc(Tclunk, u32(3))
            before = int(proxy.stats()["upstream_walks"])
            reader.walk(1, 3, ["media", "series"])
            # An upstream partial walk through the prefix isn't a successful
            # client walk. Its destination number must remain available.
            with self.assertRaisesRegex(P9Error, "walk failed"):
                reader.walk(3, 4, ["absent"])
            reply = reader.walk(3, 4, ["movie"])
            row = reader.stat(4)
            self.assertEqual(reply, u16(1) + qid_bytes(row["qid_type"], row["qid_version"], row["qid_path"]))
            self.assertEqual(int(proxy.stats()["upstream_walks"]), before + 2)
            reader.rpc(Tclunk, u32(4))
            reader.walk(3, 4, ["movie"])
            self.assertEqual(int(proxy.stats()["upstream_walks"]), before + 2)
            opens = link.opens_by_qid[row["qid_path"]]
            reader.open(4)
            self.assertGreater(link.opens_by_qid[row["qid_path"]], opens)
            self.assertEqual(reader.read(4, 0, 5), b"video")
            reader.rpc(Tclunk, u32(4))

            # Adding a child bumps the directory revision without replacing
            # it. Once the saved negative evidence has expired, binding the
            # same directory and retrying must still work.
            (folder / "added").touch()
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                db.execute("UPDATE metadata SET observed=1 WHERE path='media/series' AND kind=1")
                db.commit()
            reader.walk(3, 4, ["added"])
            self.assertEqual(reader.stat(4)["name"], "added")

    def test_new_child_below_replaced_cached_parent_does_not_retarget_fid(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        (folder / "movie").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(origin) as proxy, self.client(proxy) as reader:
            self.directory(reader)
            reader.walk(1, 3, ["media"])
            folder.rename(export / "old")
            folder.mkdir()
            os.link(export / "old/movie", folder / "movie")
            with self.assertRaisesRegex(P9Error, "stale"):
                reader.walk(3, 4, ["movie"])
            reader.rpc(Tclunk, u32(3))
            # The speculative full walk installed a fid upstream. Its
            # replacement and the original parent must both be reusable.
            reader.walk(1, 3, ["media"])
            reader.walk(3, 4, ["movie"])
            self.assertEqual(reader.stat(4)["name"], "movie")

    def test_flushed_replacement_walk_keeps_its_cleanup_separate_from_reused_tag(self):
        walk, clunk = threading.Event(), threading.Event()

        class HoldCleanup(StandaloneLink):
            temporary = delayed = None

            def _send_response(self, conn, kind, tag, payload, response):
                if tag == 123 and kind == Twalk:
                    if payload.endswith(s9("movie")):
                        self.temporary = payload[4:8]
                        walk.wait(5)
                    elif self.delayed:
                        conn.sendall(self.delayed)
                        clunk.set()
                if kind == Tclunk and payload == self.temporary:
                    # Let Rflush overtake just the cleanup acknowledgement.
                    self.delayed = response
                    return
                super()._send_response(conn, kind, tag, payload, response)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HoldCleanup(origin.port, latency_ms=1))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            self.directory(reader)
            reader.walk(1, 3, ["media"])
            folder.rename(export / "old")
            folder.mkdir()
            (folder / "movie").touch()
            try:
                send_frame(reader.sock, Twalk, 123, u32(3) + u32(4) + u16(1) + s9("movie"))
                send_frame(reader.sock, Tflush, 124, u16(123))
                self.assertTrue(wait_for(lambda: link.requests[Tflush]))
                walk.set()
                self.assertEqual(recv_frame(reader.sock), (Rflush, 124, b""))
                # The client's tag is free even while the upstream clunk
                # for the discarded replacement is still on the wire.
                send_frame(reader.sock, Twalk, 123, u32(1) + u32(5) + u16(1) + s9("."))
                self.assertTrue(clunk.wait(1))
            finally:
                walk.set()
            self.assertEqual(recv_frame(reader.sock)[:2], (Rwalk, 123))
            reader.walk(1, 4, ["."])

    def test_unlisted_parent_and_many_cached_children_need_no_upstream_fids(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        library = export / "library"
        library.mkdir()
        for i in range(6):
            (library / str(i)).mkdir()
            (library / str(i) / "track").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(StandaloneLink(origin.port, latency_ms=0))
        with self.proxy(link, "--metadata-depth", "1") as proxy, self.client(proxy) as reader:
            # Enter the current folder directly without ever listing its parent.
            reader.walk(1, 4, ["library"])
            entries = self.directory(reader, 4)
            for name in entries:
                reader.walk(4, 5, [name])
                self.directory(reader, 5)
                reader.rpc(Tclunk, u32(5))
            reader.rpc(Tclunk, u32(4))
            before = self.stats(proxy)
            reader.walk(1, 4, ["library"])
            self.assertEqual(self.directory(reader, 4), entries)
            for fid, name in enumerate(entries, 10):
                reader.walk(4, fid, [name])
                reader.open(fid)
            for fid in range(10, 10 + len(entries)):
                self.assertEqual([e["name"] for e in reader.readdir(fid, 8000)], ["track"])
                reader.rpc(Tclunk, u32(fid))
            reader.rpc(Tclunk, u32(4))
            after = self.stats(proxy)
            self.assertEqual(int(after["directory_open_cache_hits"]) - int(before["directory_open_cache_hits"]), 7)
            self.assertEqual(int(after["walk_cache_hits"]) - int(before["walk_cache_hits"]), 7)
            self.assertEqual(after["directory_upstream_reads"], before["directory_upstream_reads"])

    def test_full_client_read_establishes_eof_when_prefetch_slot_is_busy(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ("busy", "empty", "small"):
            (export / name).mkdir()
        (export / "busy/keep-buffered").touch()
        (export / "small/track").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(origin, "--metadata-depth", "1") as proxy, self.client(proxy) as reader:
            self.directory(reader)
            reader.walk(1, 3, ["busy"])
            reader.open(3)  # Leave its prefetched page unread throughout both visits.
            for visit in range(2):
                before = self.stats(proxy)
                for name, expected in [("empty", set()), ("small", {"track"})]:
                    reader.walk(1, 4, [name])
                    self.assertEqual(set(self.directory(reader, 4, count=8192 - 24)), expected)
                    reader.rpc(Tclunk, u32(4))
                if visit:
                    after = self.stats(proxy)
                    self.assertEqual(int(after["directory_open_cache_hits"]) - int(before["directory_open_cache_hits"]), 2)
                    self.assertEqual(after["directory_upstream_reads"], before["directory_upstream_reads"])

    def test_warm_listing_and_completion_finish_while_upstream_is_held(self):
        release = threading.Event()
        release.set()

        class HeldReplies(StandaloneLink):
            def _send_response(self, conn, *args):
                release.wait(5)
                super()._send_response(conn, *args)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        for i in range(32):
            (folder / f"clip{i}").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldReplies(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            self.directory(reader)
            reader.walk(1, 4, ["media"])
            expected = self.directory(reader, 4)
            self.wait_for_listing("media")
            reader.rpc(Tclunk, u32(4))
            release.clear()
            try:
                reader.walk(1, 4, ["media"])
                self.assertEqual(self.directory(reader, 4, count=256), expected)
                for name in expected:
                    if name.startswith("clip1"):
                        reader.walk(4, 5, [name])
                        self.assertEqual(reader.stat(5), expected[name])
                        reader.rpc(Tclunk, u32(5))
                reader.walk(4, 5, [])
                reader.open(5)
                first = reader.read(5, 0, 256)
                self.assertTrue(first)
                with self.assertRaisesRegex(P9Error, "offset"):
                    reader.read(5, 1, 256)
                self.assertEqual(reader.read(5, 0, 256), first)
                reader.rpc(Tclunk, u32(4))
                self.assertEqual({r["name"]: r for r in reader.readdir(5, 256, fill_buffer=True)}, expected)
                reader.rpc(Tclunk, u32(5))
            finally:
                release.set()

    def test_first_root_listing_after_remount_joins_inflight_capability_probe(self):
        seen, release = threading.Event(), threading.Event()

        class HoldCapability(StandaloneLink):
            hold = False

            def _send_response(self, conn, kind, tag, payload, response):
                if self.hold and kind == Tattach:
                    _, pos = read_string(payload, 8)
                    name, _ = read_string(payload, pos)
                    if name:
                        seen.set()
                        release.wait(5)
                super()._send_response(conn, kind, tag, payload, response)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "file").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HoldCapability(origin.port, latency_ms=5))
        with self.proxy(link) as proxy:
            with self.client(proxy) as first:
                expected = self.directory(first)
            link.hold = True
            with self.client(proxy) as reader:
                try:
                    self.assertTrue(seen.wait(1))
                    send_frame(reader.sock, Twalk, 100, u32(1) + u32(2) + u16(0))
                    self.assertEqual(reader.rpc(Tflush, u16(400))[0], Rflush)
                finally:
                    release.set()
                self.assertEqual(recv_frame(reader.sock)[:2], (Rwalk, 100))
                reader.open(2)
                self.assertEqual({row["name"]: row for row in reader.readdir(2, 8000)}, expected)
                reader.rpc(Tclunk, u32(2))
                self.assertEqual(self.stats(proxy)["directory_open_cache_hits"], "1")

    def test_expired_directory_access_is_scoped_to_the_active_attachment(self):
        class Restricted(StandaloneLink):
            deny = False

            def _handle(self, kind, tag, payload, fids):
                if self.deny and kind == Topen:
                    return frame(Rerror, tag, s9("directory open denied"))
                return super()._handle(kind, tag, payload, fids)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "listed").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(Restricted(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            expected = self.directory(reader)
            self.wait_for_listing("")
            link.deny = True
            self.assertEqual(self.directory(reader), expected)
            reader.walk(1, 3, ["listed"])
            with self.assertRaisesRegex(P9Error, "open denied"):
                reader.open(3)
            reader.attach(10, uname="other")
            reader.walk(10, 2, [])
            with self.assertRaisesRegex(P9Error, "open denied"):
                reader.open(2)
            reader.rpc(Tclunk, u32(2))
            self.assertEqual(self.directory(reader), expected)
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                db.execute("UPDATE metadata SET opened=1 WHERE kind=1")
                db.commit()
            # The original user and tree still have this session's grant.
            # A different attach must prove expired access again. The denial
            # also withdraws the original grant on the very next open.
            self.assertEqual(self.directory(reader), expected)
            with self.client(proxy) as reconnected:
                with self.assertRaisesRegex(P9Error, "open denied"):
                    self.directory(reconnected)
            reader.walk(1, 2, [])
            with self.assertRaisesRegex(P9Error, "open denied"):
                reader.open(2)
            reader.rpc(Tclunk, u32(2))

    def test_expired_browse_is_local_until_background_refresh_withdraws_access(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        (folder / "track").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldOrigin(origin.port))
        with self.proxy(link, "--stat-expiry", "1s") as proxy, self.client(proxy) as reader:
            def visit():
                reader.walk(1, 4, ["media"])
                entries = self.directory(reader, 4)
                reader.walk(4, 5, ["track"])
                self.assertEqual(reader.stat(5)["qid_path"], entries["track"]["qid_path"])
                reader.rpc(Tclunk, u32(5))
                reader.rpc(Tclunk, u32(4))
                return entries

            expected = visit()
            time.sleep(1.05)
            folder.rename(export / "gone")
            link.release.clear()
            try:
                self.assertEqual(visit(), expected)
                self.assertTrue(link.checking.wait(1))
            finally:
                link.release.set()
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertTrue(wait_for(lambda: not db.execute(
                    "SELECT 1 FROM metadata WHERE path='media' AND kind=1").fetchone()))
            with self.assertRaises(P9Error):
                reader.walk(1, 4, ["media"])

    def test_first_details_after_names_only_visit_do_not_wait_for_expired_listing(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        for i in range(10):
            (folder / f"clip{i}").write_bytes(bytes(i))
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldOrigin(origin.port))
        with self.proxy(link, "--stat-expiry", "1s") as proxy, self.client(proxy) as reader:
            # A names-only listing checks every child on the origin. The mount
            # doesn't need a separate Twalk until the user asks for details.
            reader.walk(1, 4, ["media"])
            listed = self.directory(reader, 4)
            reader.rpc(Tclunk, u32(4))
            time.sleep(1.05)
            (folder / "clip0").write_bytes(b"new")
            link.release.clear()
            try:
                reader.walk(1, 4, ["media"])
                self.assertEqual(self.directory(reader, 4), listed)
                before = self.stats(proxy)
                for i, name in enumerate(listed):
                    if i % 2:
                        reader.walk(4, 5, [name])
                    else:
                        reader.walk(1, 5, ["media", name])
                    self.assertEqual(reader.stat(5), listed[name])
                    reader.rpc(Tclunk, u32(5))
                after = self.stats(proxy)
                self.assertEqual(int(after["listing_stat_hits"]) - int(before["listing_stat_hits"]), len(listed))
                self.assertEqual(after["sqlite_metadata_hits"], before["sqlite_metadata_hits"])
                self.assertTrue(link.checking.wait(1))
            finally:
                link.release.set()
            self.assertTrue(wait_for(lambda: self.directory(reader, 4)["clip0"]["length"] == 3))

    def test_only_a_fresh_listing_can_establish_child_walks_on_another_attachment(self):
        release = threading.Event()
        release.set()

        class Restricted(StandaloneLink):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tread:
                    release.wait(5)  # Prevent a background stamp from renewing the listing.
                if kind == Twalk and payload.endswith(s9("track")):
                    return frame(Rerror, tag, s9("walk denied"))
                return super()._handle(kind, tag, payload, fids)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "track").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(Restricted(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as first, self.client(proxy) as second:
            expected = self.directory(first)
            self.assertEqual(self.directory(second), expected)
            release.clear()
            try:
                with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                    db.execute("UPDATE metadata SET opened=1,observed=1")
                    db.execute("UPDATE walk_proofs SET observed=1")
                    db.commit()
                # The second attachment saw the fresh listing while the third
                # only saw a stale replay after a successful directory open.
                second.walk(1, 3, ["track"])
                self.assertEqual(second.stat(3), expected["track"])
                second.rpc(Tclunk, u32(3))
                with self.client(proxy) as third:
                    self.assertEqual(self.directory(third), expected)
                    with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                        db.execute("BEGIN IMMEDIATE")
                        try:
                            with self.assertRaisesRegex(P9Error, "walk denied"):
                                third.walk(1, 3, ["track"])
                            # The previous visitor cannot reuse the proof
                            # while the denial is still waiting to persist.
                            with self.assertRaisesRegex(P9Error, "walk denied"):
                                second.walk(1, 3, ["track"])
                        finally:
                            db.rollback()
            finally:
                release.set()

    def test_browse_pipelines_siblings_and_publishes_only_complete_authorized_listings(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        library = export / "library"
        extra = {"cached", "denied", "changed", "long"}
        for name in extra | {"first", "second"}:
            (library / name).mkdir(parents=True)
            (library / name / "track").touch()
        (library / "long/more").touch()
        batched = threading.Event()

        class Burst(StandaloneLink):
            def _handle(self, kind, tag, payload, fids):
                fid = int.from_bytes(payload[:4], "little")
                if kind == Twalk and len(payload) > 10:
                    fids[int.from_bytes(payload[4:8], "little")] = read_string(payload, 10)[0]
                name = fids.get(fid)
                if kind == Topen and name == "denied":
                    return frame(Rerror, tag, s9("not readable"))
                if kind == Tstat and name == "changed":
                    (library / "changed/new").touch()
                response = super()._handle(kind, tag, payload, fids)
                if kind == Tread and name == "long" and not int.from_bytes(payload[4:12], "little"):
                    size = 2 + int.from_bytes(response[11:13], "little")
                    return frame(Rread, tag, u32(size) + response[11:11 + size])
                return response

            def _send_response(self, conn, kind, tag, payload, response):
                if kind == Twalk and len(payload) > 10 and read_string(payload, 10)[0] in extra:
                    # A serial scanner cannot get past the first held reply.
                    if not hasattr(self.upstream, "held"):
                        self.upstream.held = []
                    self.upstream.held.append(response)
                    if len(self.upstream.held) == len(extra):
                        conn.sendall(b"".join(reversed(self.upstream.held)))
                        batched.set()
                    return
                super()._send_response(conn, kind, tag, payload, response)

        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(Burst(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            reader.walk(1, 4, ["library"])
            self.directory(reader, 4)
            for name in ("first", "second"):
                reader.walk(4, 5, [name])
                self.directory(reader, 5)
                reader.rpc(Tclunk, u32(5))
            self.assertTrue(batched.wait(2))
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                def saved():
                    return {s for s, in db.execute("SELECT path FROM metadata WHERE kind=1 AND parent='library'")}
                self.assertTrue(wait_for(lambda: "library/cached" in saved()))
                self.assertEqual(saved(), {"library/first", "library/second", "library/cached"})
            before = self.stats(proxy)
            reader.walk(4, 5, ["cached"])
            self.assertEqual(set(self.directory(reader, 5)), {"track"})
            reader.walk(5, 6, ["track"])
            self.assertEqual(reader.stat(6)["name"], "track")
            after = self.stats(proxy)
            self.assertEqual(int(after["directory_open_cache_hits"]) - int(before["directory_open_cache_hits"]), 1)
            self.assertEqual(int(after["walk_cache_hits"]) - int(before["walk_cache_hits"]), 2)

    def test_browse_publishes_ready_sibling_while_an_earlier_walk_is_held(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        library = export / "library"
        siblings = {"album-a", "album-b"}
        for name in siblings | {"first", "second"}:
            (library / name).mkdir(parents=True)
            (library / name / "track").touch()
        captured = threading.Event()
        send_lock = threading.Lock()
        held = []

        class HoldFirstSibling(StandaloneLink):
            def _send_response(self, conn, kind, tag, payload, response):
                with send_lock:
                    if kind == Twalk and len(payload) > 10 and not held:
                        name, _ = read_string(payload, 10)
                        if name in siblings:
                            held.append((name, conn, response))
                            captured.set()
                            return
                    super()._send_response(conn, kind, tag, payload, response)

        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HoldFirstSibling(origin.port, latency_ms=150))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            reader.walk(1, 4, ["library"])
            self.directory(reader, 4)
            for name in ("first", "second"):
                reader.walk(4, 5, [name])
                self.directory(reader, 5)
                reader.rpc(Tclunk, u32(5))
            self.assertTrue(captured.wait(3))
            slow, conn, response = held[0]
            fast, = siblings - {slow}
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                def saved():
                    return {path for path, in db.execute("SELECT path FROM metadata WHERE kind=1 AND parent='library'")}

                try:
                    self.assertTrue(wait_for(lambda: f"library/{fast}" in saved()))
                    self.assertNotIn(f"library/{slow}", saved())
                    before = self.stats(proxy)
                    with self.client(proxy) as second:
                        second.walk(1, 4, ["library", fast])
                        self.assertEqual(set(self.directory(second, 4)), {"track"})
                    after = self.stats(proxy)
                    self.assertEqual(int(after["directory_open_cache_hits"]) -
                                     int(before["directory_open_cache_hits"]), 1)
                finally:
                    with send_lock:
                        conn.sendall(response)
                self.assertTrue(wait_for(lambda: f"library/{slow}" in saved()))

    def test_browse_rechecks_expired_sibling_opens_and_honors_a_denial(self):
        class Restricted(StandaloneLink):
            restricted = False

            def _handle(self, kind, tag, payload, fids):
                if kind == Twalk and len(payload) > 10:
                    fids[int.from_bytes(payload[4:8], "little")] = read_string(payload, 10)[0]
                if self.restricted and kind == Topen and fids.get(int.from_bytes(payload[:4], "little")) == "denied":
                    return frame(Rerror, tag, s9("access withdrawn"))
                return super()._handle(kind, tag, payload, fids)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        names = ("first", "second", "allowed", "denied")
        for name in names:
            (export / name).mkdir()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(Restricted(origin.port, latency_ms=0))
        with self.proxy(link, "--no-directory-open-cache") as proxy, self.client(proxy) as reader:
            self.directory(reader)
            self.wait_for_listing("")
            for name in names:
                reader.walk(1, 4, [name])
                self.directory(reader, 4)
                self.wait_for_listing(name)
                reader.rpc(Tclunk, u32(4))
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            db.execute("UPDATE metadata SET opened=1 WHERE kind=1 AND path!=''")
            db.commit()
            link.restricted = True
            with self.proxy(link) as proxy, self.client(proxy) as reader:
                self.directory(reader)
                for name in names[:2]:
                    reader.walk(1, 4, [name])
                    self.directory(reader, 4)
                    reader.rpc(Tclunk, u32(4))

                def opened(name):
                    return db.execute("SELECT opened FROM metadata WHERE kind=1 AND path=?", (name,)).fetchone()[0]
                self.assertTrue(wait_for(lambda: opened("allowed") > 1))
                self.assertTrue(wait_for(lambda: opened("denied") == 0))
                before = int(self.stats(proxy)["directory_open_cache_hits"])
                reader.walk(1, 5, ["allowed"])
                self.assertEqual(self.directory(reader, 5), {})
                self.assertEqual(int(self.stats(proxy)["directory_open_cache_hits"]), before + 1)
                reader.walk(1, 6, ["denied"])
                with self.assertRaisesRegex(P9Error, "access withdrawn"):
                    self.directory(reader, 6)

    def test_retiring_upstream_parent_materializes_open_directory_and_keeps_cursor(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for i in range(12):
            (export / f"clip{i}").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(StandaloneLink(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            qid = reader.stat(1)["qid_path"]
            expected = self.directory(reader)
            self.wait_for_listing("")
            opens = link.opens_by_qid[qid]
            reader.walk(1, 4, [])
            reader.open(4)
            pages = reader.readdir(4, 192)
            first = next(pages)
            self.assertEqual(link.opens_by_qid[qid], opens)
            reader.rpc(Tclunk, u32(1))
            self.assertEqual(link.opens_by_qid[qid], opens + 1)
            self.assertEqual({r["name"]: r for r in [first, *pages]}, expected)
            reader.rpc(Tclunk, u32(4))

    def test_legacy_listing_and_directory_open_cache_opt_out(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "file").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(StandaloneLink(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            qid = reader.stat(1)["qid_path"]
            expected = self.directory(reader)
            self.wait_for_listing("")
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            db.execute("ALTER TABLE metadata DROP COLUMN opened")
            db.execute("ALTER TABLE metadata DROP COLUMN checked")
            db.commit()
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            opens = link.opens_by_qid[qid]
            self.assertEqual(self.directory(reader), expected)
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT opened>0 FROM metadata WHERE path='' AND kind=1").fetchone() == (1,)))
            self.assertEqual(self.directory(reader), expected)
            self.assertEqual(link.opens_by_qid[qid], opens + 1)
        with self.proxy(link, "--no-directory-open-cache") as proxy, self.client(proxy) as reader:
            opens = link.opens_by_qid[qid]
            self.assertEqual(self.directory(reader), expected)
            self.assertEqual(self.directory(reader), expected)
            self.assertEqual(link.opens_by_qid[qid], opens + 2)

    def test_checked_listing_serves_missing_names_and_details_without_binding_fids(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "empty").mkdir()
        (export / "album").mkdir()
        for i in range(20):
            (export / "album" / f"track{i}").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldOrigin(origin.port))
        for visit in range(2):
            with self.proxy(link) as proxy, self.client(proxy) as reader:
                self.directory(reader)
                for folder in ("empty", "album"):
                    reader.walk(1, 3, [folder])
                    rows = self.directory(reader, 3)
                    proxy.proc.stdin.write(f"stats {folder}\n")
                    proxy.proc.stdin.flush()
                    self.assertRegex(proxy.proc.stdout.readline(),
                                     rf"directory  {len(rows)} entries  age [0-9]+s  walk-checked")
                    before = proxy.stats()
                    link.release.clear()
                    try:
                        for missing in (".directory", "cover.jpg", ".directory"):
                            with self.assertRaisesRegex(P9Error, "walk failed"):
                                reader.walk(3, 4, [missing])
                        # Neither a failed local walk nor a clunk may leave
                        # the destination fid allocated.
                        for name, stat in rows.items():
                            reader.walk(3, 4, [name])
                            self.assertEqual(reader.stat(4), stat)
                            reader.rpc(Tclunk, u32(4))
                        reader.rpc(Tclunk, u32(3))
                    finally:
                        link.release.set()
                    after = proxy.stats()
                    for key in ("upstream_walks", "sqlite_metadata_hits"):
                        self.assertEqual(after[key], before[key], (visit, folder, key))
                    self.assertEqual(int(after["negative_walk_hits"]) - int(before["negative_walk_hits"]), 3)
                    self.assertEqual(int(after["listing_stat_hits"]) - int(before["listing_stat_hits"]), len(rows))

    def test_saved_directory_answers_missing_names_before_readdir(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        (folder / "movie").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldOrigin(origin.port))
        with self.proxy(link) as proxy:
            with self.client(proxy) as seed:
                seed.walk(1, 3, ["media"])
                self.assertIn("movie", self.directory(seed, 3))

            clunks = link.requests[Tclunk]
            with self.client(proxy) as reader:
                reader.walk(1, 3, ["media"])
                # Leave capability discovery out of the held lookup. The
                # marker fid's clunk means the proxy accepted its reply.
                self.assertTrue(wait_for(lambda: link.requests[Tclunk] > clunks))
                before = self.stats(proxy)
                link.release.clear()
                try:
                    for name in ("@osc.lua", "@ytdl_hook.lua", "movie.srt"):
                        with self.assertRaisesRegex(P9Error, "walk failed"):
                            reader.walk(3, 4, [name])
                    reader.walk(3, 4, ["movie"])
                    self.assertEqual(reader.stat(4)["name"], "movie")
                    reader.rpc(Tclunk, u32(4))
                finally:
                    link.release.set()
                after = self.stats(proxy)
                self.assertEqual(after["upstream_walks"], before["upstream_walks"])
                self.assertEqual(int(after["negative_walk_hits"]) - int(before["negative_walk_hits"]), 3)

            # The snapshot is scoped to the attached user.
            with self.client(proxy, user="other") as reader:
                reader.walk(1, 3, ["media"])
                with self.assertRaisesRegex(P9Error, "walk failed"):
                    reader.walk(3, 4, ["movie.srt"])
                self.assertEqual(self.stats(proxy)["negative_walk_hits"], after["negative_walk_hits"])

    def test_negative_walk_lifetime_is_capped_and_scoped_to_checked_listing(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(origin) as proxy, self.client(proxy) as reader:
            self.assertEqual(self.directory(reader), {})
            self.wait_for_listing("")
            (export / "new").touch()
            with self.assertRaisesRegex(P9Error, "walk failed"):
                reader.walk(1, 3, ["new"])
            reader.attach(10, uname="other")
            reader.walk(10, 11, ["new"])
            self.assertEqual(proxy.stats()["negative_walk_hits"], "1")
            time.sleep(5.05)
            reader.walk(1, 3, ["new"])
            self.assertEqual(reader.stat(3)["name"], "new")
            self.assertEqual(proxy.stats()["negative_walk_hits"], "1")

    def test_misses_do_not_cancel_background_confirmation_of_expired_names(self):
        release = threading.Event()
        checking = threading.Event()

        class HeldStamp(StandaloneLink):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tread and not release.is_set():
                    checking.set()
                    release.wait(5)
                return super()._handle(kind, tag, payload, fids)

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "track").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HeldStamp(origin.port, latency_ms=0))
        release.set()
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            rows = self.directory(reader)
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                db.execute("UPDATE metadata SET observed=1, opened=1 WHERE kind=1")
                db.commit()
                token, = db.execute("SELECT observation FROM metadata WHERE kind=1").fetchone()
            release.clear()
            try:
                self.assertEqual(self.directory(reader), rows)
                self.assertTrue(checking.wait(1))
                with self.assertRaisesRegex(P9Error, "walk failed"):
                    reader.walk(1, 3, [".directory"])
                self.assertEqual(proxy.stats()["upstream_walk_failures"], "1")
                # A changed scan could contain the just-denied name and
                # must lose its publication token. An identical stamp can
                # still confirm the old snapshot after this denial.
                with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                    self.assertTrue(wait_for(lambda: db.execute(
                        "SELECT observation FROM metadata WHERE kind=1").fetchone() != (token,)))
            finally:
                release.set()
            self.assertTrue(wait_for(lambda: int(proxy.stats()["metadata_stamp_hits"]) >= 1))
            with self.assertRaisesRegex(P9Error, "walk failed"):
                reader.walk(1, 3, ["cover.jpg"])
            self.assertEqual(proxy.stats()["negative_walk_hits"], "1")

    def test_first_old_preview_probe_checks_cached_siblings_without_loading_unseen_folders(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ("a", "b", "c", "unseen"):
            (export / name).mkdir()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(origin, "--no-directory-open-cache") as proxy, self.client(proxy) as reader:
            self.directory(reader)
            for fid, name in enumerate(("a", "b", "c"), 3):
                reader.walk(1, fid, [name])
                self.assertEqual(self.directory(reader, fid), {})
            # Age the directory images but leave the normal stat TTL valid.
            # The absent preview must use the shorter deadline.
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                old = int(time.time()) - 15
                db.execute("UPDATE metadata SET observed=?,modified=1 WHERE path!='' AND kind=1", (old,))
                db.commit()
                self.assertEqual(self.directory(reader, 3), {})
                with self.assertRaisesRegex(P9Error, "walk failed"):
                    reader.walk(3, 8, [".directory"])
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT count(*) FROM metadata WHERE kind=1 AND path IN ('b','c') AND observed>?",
                    (old,)).fetchone() == (2,)))
                self.assertEqual(db.execute("SELECT count(*) FROM metadata WHERE path='unseen' AND kind=1").fetchone(),
                                 (0,))
                self.assertEqual(self.directory(reader, 4), {})
                with self.assertRaisesRegex(P9Error, "walk failed"):
                    reader.walk(4, 8, [".directory"])
                self.assertEqual(proxy.stats()["negative_walk_hits"], "1")

    def test_missing_name_requires_complete_checked_directory(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "track").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        for target, options in ((self.origin({"track": b""}), ()),
                                (origin, ("--metadata-readahead", "120")),
                                (origin, ("--no-lookup-cache",)),
                                (origin, ("--stat-expiry", "0"))):
            with self.proxy(target, *options) as proxy, self.client(proxy) as reader:
                self.assertIn("track", self.directory(reader))
                before = int(proxy.stats()["upstream_walk_failures"])
                with self.assertRaises(P9Error):
                    reader.walk(1, 4, ["absent"])
                self.assertEqual(proxy.stats()["negative_walk_hits"], "0")
                self.assertEqual(int(proxy.stats()["upstream_walk_failures"]), before + 1, options)

    def test_standalone_directory_authorizes_child_details_in_one_listing(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        for i in range(32):
            (folder / f"clip{i}").write_bytes(bytes(i))
        (folder / "alias").symlink_to("clip4")
        (folder / "missing").symlink_to("missing-target")
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(StandaloneLink(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            reader.walk(1, 4, ["media"])
            listed = self.directory(reader, 4)
            self.assertEqual(set(listed), {f"clip{i}" for i in range(32)} | {"alias"})
            self.assertEqual(listed["alias"]["qid_path"], listed["clip4"]["qid_path"])
            self.wait_for_listing("media")
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM walk_proofs WHERE path LIKE 'media/%'").fetchone(),
                                 (len(listed),))
            before = link.requests.copy()
            for name in sorted(listed):
                reader.walk(4, 5, [name])
                self.assertEqual(reader.stat(5), listed[name])
                reader.rpc(Tclunk, u32(5))
            self.assertEqual(link.requests, before)

            # A separately attached user must establish its own search evidence.
            reader.attach(10, uname="another")
            reader.walk(10, 11, ["media"])
            before = link.requests[Twalk]
            reader.walk(11, 12, ["clip0"])
            self.assertEqual(link.requests[Twalk], before + 1)

        with self.proxy(link) as proxy, self.client(proxy) as reader:
            reader.walk(1, 4, ["media"])
            before = link.requests[Twalk]
            reader.walk(4, 5, ["alias"])
            self.assertEqual(reader.stat(5), listed["alias"])
            self.assertEqual(link.requests[Twalk], before)
            self.assertTrue(wait_for(lambda: int(self.stats(proxy)["metadata_stamp_hits"]) >= 1))
            # The origin must bind and authorize an open even after a local walk.
            (folder / "alias").unlink()
            (folder / "alias").symlink_to("clip7")
            opens = link.opens_by_qid[listed["clip7"]["qid_path"]]
            with self.assertRaisesRegex(P9Error, "stale"):
                reader.open(5)
            self.assertGreater(link.requests[Twalk], before)
            self.assertEqual(link.opens_by_qid[listed["clip7"]["qid_path"]], opens)

    def test_unrecognized_stamp_attachment_does_not_authorize_listed_names(self):
        class Restricted(GateServer):
            def _handle(self, kind, tag, payload, fids):
                if kind == Twalk and payload.endswith(s9("hidden")):
                    return frame(Rerror, tag, s9("search denied"))
                return super()._handle(kind, tag, payload, fids)

        target = self.stack.enter_context(Restricted({"hidden": b"x"}, latency_ms=0))
        target.hold = None
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            self.assertIn("hidden", self.directory(reader))
            for _ in range(2):
                with self.assertRaisesRegex(P9Error, "search denied"):
                    reader.walk(1, 3, ["hidden"])

    def test_root_relative_details_use_each_verified_component_across_restart(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        movie = folder / "movie"
        movie.write_bytes(b"video")
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(StandaloneLink(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            parent = self.directory(reader)["media"]
            reader.walk(1, 4, ["media"])
            child = self.directory(reader, 4)["movie"]
            self.wait_for_listing("")
            self.wait_for_listing("media")

        with self.proxy(link) as proxy, self.client(proxy) as reader:
            before = int(self.stats(proxy)["walk_cache_hits"])
            walked = reader.walk(1, 5, ["media", "movie"])
            self.assertEqual(walked, u16(2) + b"".join(
                qid_bytes(r["qid_type"], r["qid_version"], r["qid_path"]) for r in (parent, child)))
            self.assertEqual(reader.stat(5), child)
            reader.rpc(Tclunk, u32(5))
            self.assertEqual(int(self.stats(proxy)["walk_cache_hits"]), before + 1)
            reader.walk(1, 5, ["media", "movie"])
            reader.open(5)
            self.assertEqual(reader.read(5, 0, 5), b"video")
            reader.rpc(Tclunk, u32(5))
            reader.walk(1, 5, ["media", "movie"])
            # Preserve the leaf inode across an ancestor replacement. Replaying
            # this path must detect the changed directory before authorizing open.
            folder.rename(export / "old")
            folder.mkdir()
            os.link(export / "old/movie", movie)
            (folder / "new").touch()
            # A miss in the final component also exposes the replacement in a
            # successful upstream walk. Later lookups must use the new parent.
            fresh = reader.walk(1, 7, ["media", "new"])
            self.assertNotEqual(fresh[2:15], walked[2:15])
            after = reader.walk(1, 8, ["media", "movie"])
            self.assertEqual(after[2:15], fresh[2:15])
            opens = link.opens_by_qid[child["qid_path"]]
            with self.assertRaisesRegex(P9Error, "stale"):
                reader.open(5)
            self.assertEqual(link.opens_by_qid[child["qid_path"]], opens)

    def test_listing_a_directory_clone_renews_lookups_from_the_original_fid(self):
        root_check = threading.Event()
        release_root = threading.Event()

        class HoldParentListing(StandaloneLink):
            hold_qid = None

            def _handle(self, kind, tag, payload, fids):
                fid = int.from_bytes(payload[:4], "little")
                reply = super()._handle(kind, tag, payload, fids)
                if reply[4] == Ropen:
                    fids[fid] = int.from_bytes(reply[12:20], "little")
                elif kind == Tclunk:
                    fids.pop(fid, None)
                elif kind == Tread and self.hold_qid is not None and fids.get(fid) == self.hold_qid:
                    root_check.set()
                    if not release_root.wait(5):
                        raise AssertionError("parent directory read was never released")
                return reply

        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        for i in range(12):
            (folder / f"movie{i}").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(HoldParentListing(origin.port, latency_ms=0))
        with self.proxy(link) as proxy, self.client(proxy) as reader:
            root_qid = reader.stat(1)["qid_path"]
            parent = self.directory(reader)["media"]
            reader.walk(1, 4, ["media"])
            old = self.directory(reader, 4)
            link.hold_qid = root_qid
            (folder / "added").touch()
            try:
                self.assertTrue(wait_for(lambda: "added" in self.directory(reader, 4)))
                self.assertTrue(root_check.wait(2))
                # The child scan is current while its parent's stat is still old.
                self.assertEqual(reader.stat(4)["qid_path"], parent["qid_path"])
            finally:
                release_root.set()
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT 1 FROM metadata WHERE path='media' AND kind=0 AND version!=?",
                    (parent["qid_version"],)).fetchone()))
            before = int(self.stats(proxy)["walk_cache_hits"])
            for name, entry in old.items():
                reader.walk(4, 5, [name])
                self.assertEqual(reader.stat(5), entry)
                reader.rpc(Tclunk, u32(5))
            self.assertEqual(int(self.stats(proxy)["walk_cache_hits"]) - before, len(old))

    def test_partial_walk_sees_replacement_of_a_previously_listed_directory(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        (folder / "movie").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(origin) as proxy, self.client(proxy) as reader:
            parent = self.directory(reader)["media"]
            reader.walk(1, 4, ["media"])
            self.assertIn("movie", self.directory(reader, 4))
            folder.rename(export / "previous")
            folder.mkdir()
            # A short Rwalk carries an authoritative QID for the new directory
            # even though no fid was installed for the missing leaf.
            walk = u32(1) + u32(5) + u16(2) + s9("media")
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    kind, prefix = reader.rpc(Twalk, walk + s9("absent"))
                    self.assertEqual((kind, prefix[:2]), (Rwalk, u16(1)))
                    self.assertNotEqual(int.from_bytes(prefix[7:15], "little"), parent["qid_path"])
                    self.assertEqual(reader.rpc(Twalk, walk + s9("movie")), (Rwalk, prefix))
                finally:
                    db.rollback()

    def test_deep_walk_renews_expired_prefix_and_preserves_partial_walk_semantics(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "top/media"
        folder.mkdir(parents=True)
        (folder / "one").touch()
        (folder / "two").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        prefix = ["top", "media"]
        with self.proxy(origin) as proxy, self.client(proxy) as reader:
            directories = reader.walk(1, 4, prefix)
            listed = self.directory(reader, 4)
            # Neither ancestor was listed. Only the successful walk through it
            # and the directory listing at the destination are available.
            before = int(self.stats(proxy)["walk_cache_hits"])
            reader.walk(1, 5, prefix + ["one"])
            self.assertEqual(reader.stat(5), listed["one"])
            self.assertEqual(int(self.stats(proxy)["walk_cache_hits"]), before + 1)
            self.wait_for_listing("top/media")

        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("UPDATE walk_proofs SET observed=1 WHERE path='top'").rowcount, 1)
            db.commit()
        with self.proxy(origin) as proxy, self.client(proxy) as reader:
            reader.walk(1, 5, prefix + ["one"])
            self.assertEqual(self.stats(proxy)["walk_cache_hits"], "0")
            reader.rpc(Tclunk, u32(5))
            # A failed suffix returns the origin's walked QIDs. Its newfid is
            # still free, and the lookup evidence for the prefix is still valid.
            partial = reader.rpc(Twalk, u32(1) + u32(5) + u16(3) + s9("top") + s9("media") + s9("missing"))
            self.assertEqual(partial, (Rwalk, directories))
            reader.walk(1, 5, prefix + ["two"])
            self.assertEqual(reader.stat(5), listed["two"])
            self.assertEqual(self.stats(proxy)["walk_cache_hits"], "1")

    def test_new_standalone_directory_revision_refreshes_child_walks_together(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "first").touch()
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(origin) as proxy, self.client(proxy) as reader:
            self.assertEqual(set(self.directory(reader)), {"first"})
            self.wait_for_listing("")
        (export / "second").write_bytes(b"new")
        with self.proxy(origin) as proxy, self.client(proxy) as reader:
            self.assertEqual(set(self.directory(reader)), {"first"})
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT 1 FROM walk_proofs WHERE path='second'").fetchone()))
            reader.walk(1, 3, ["second"])
            self.assertEqual(reader.stat(3)["length"], 3)
            self.assertEqual(self.stats(proxy)["walk_cache_hits"], "1")

    def test_rebinding_revised_directory_keeps_completed_child_download(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "media"
        folder.mkdir()
        movie = folder / "movie"
        data = bytes(range(251)) * 16
        movie.write_bytes(data)
        mirror = self.root / "media/movie"
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        # Leave the directory unopened until the explicit rebind below.
        with self.direct_proxy(origin) as proxy, self.client(proxy) as reader:
            self.assertIn("media", self.directory(reader))
            reader.walk(1, 3, ["media", "movie"])
            reader.open(3)
            self.assertEqual(reader.read(3, 0, len(data)), data)
            proxy.wait_cache_writes()
            self.assertEqual(mirror.read_bytes(), data)
            reader.rpc(Tclunk, u32(3))
            before = self.stats(proxy)
            reader.walk(1, 4, ["media"])
            self.assertGreater(int(self.stats(proxy)["walk_cache_hits"]), int(before["walk_cache_hits"]))
            (folder / "another").touch()
            reader.open(4)
            self.assertEqual({entry["name"] for entry in reader.readdir(4, 8000)}, {"movie", "another"})
            reader.rpc(Tclunk, u32(4))
            reader.walk(1, 5, ["media", "movie"])
            reader.open(5)
            self.assertEqual(reader.read(5, 0, len(data)), data)
            after = self.stats(proxy)
            self.assertEqual(after["cache_misses"], before["cache_misses"])
            self.assertEqual(int(after["cached_bytes_read"]) - int(before["cached_bytes_read"]), len(data))
            self.assertEqual(mirror.read_bytes(), data)

        with self.proxy(origin) as proxy, self.client(proxy) as reader:
            reader.walk(1, 3, ["media", "movie"])
            reader.open(3)
            self.assertEqual(reader.read(3, 17, 300), data[17:317])
            self.assertEqual(self.stats(proxy)["cache_misses"], "0")
            reader.rpc(Tclunk, u32(3))
            movie.write_bytes(data[::-1])
            reader.walk(1, 3, ["media", "movie"])
            reader.open(3)
            self.assertEqual(reader.read(3, 0, len(data)), data[::-1])
            self.assertEqual(self.stats(proxy)["cache_misses"], "1")

    def test_refreshing_child_atime_does_not_shorten_directory_ttl(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        album = export / "library/album"
        album.mkdir(parents=True)
        old = 1700000000
        for path in (album, album.parent):
            os.utime(path, (old, old))
        target = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            reader.walk(1, 4, ["library"])
            reader.stat(4)
            self.assertEqual(set(self.directory(reader, 4)), {"album"})
            self.wait_for_listing("library")

        # Simulate an older access time in both copies of the one child stat.
        # This also works on a noatime filesystem.
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            query = ("SELECT path,modified,wire FROM metadata WHERE (path='library' AND kind=1) "
                     "OR (path='library/album' AND kind=0) ORDER BY path")
            rows = db.execute(query).fetchall()
            self.assertEqual([modified for _, modified, _ in rows], [old, old])
            stale = [(path, modified, wire[:25] + u32(1) + wire[29:]) for path, modified, wire in rows]
            for track_atime in (False, True):
                with self.subTest(track_atime=track_atime):
                    for path, _, wire in stale:
                        db.execute("UPDATE metadata SET wire=?,observed=1 WHERE path=? AND kind=?",
                                   (wire, path, int(path == "library")))
                    db.commit()
                    options = ["--atime"] if track_atime else []
                    with self.proxy(target, *options) as proxy, self.client(proxy) as reader:
                        reader.walk(1, 4, ["library"])
                        self.directory(reader, 4)
                        self.assertTrue(wait_for(lambda: db.execute(
                            "SELECT observed FROM metadata WHERE path='library' AND kind=1").fetchone()[0] > 1))
                        self.assertEqual(db.execute(query).fetchall(), rows if track_atime else stale)

    def test_standalone_renews_a_listing_with_32_bytes_and_detects_child_only_changes(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        folder = export / "some:files"
        folder.mkdir()
        for i in range(512):
            (folder / f"item{i}").touch()
        item = folder / "item0"
        item.write_bytes(b"old")
        target = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        with self.proxy(target) as proxy, self.client(proxy, tree="tree:one") as reader:
            reader.walk(1, 4, [folder.name])
            old = self.directory(reader, 4)
            self.wait_for_listing(folder.name)
        # Model an older cache that has the stat records but no successful walks.
        dbpath = self.root / ".p9-proxy-meta/index.sqlite"
        with closing(sqlite3.connect(dbpath)) as db:
            db.execute("DELETE FROM walk_proofs")
            db.commit()
        before = int(self.stats(target)["bytes_read_by_client"])
        with self.proxy(target) as proxy, self.client(proxy, tree="tree:one") as reader:
            reader.walk(1, 4, [folder.name])
            reader.walk(4, 2, [])
            # Verification starts on the clone, before the client opens it.
            self.assertTrue(wait_for(lambda: self.stats(proxy)["metadata_stamp_hits"] == "1"))
            reader.open(2)
            self.assertEqual({row["name"]: row for row in reader.readdir(2, 8000, fill_buffer=True)}, old)
            reader.rpc(Tclunk, u32(2))
            self.assertEqual(int(self.stats(target)["bytes_read_by_client"]) - before, 32)
            with closing(sqlite3.connect(dbpath)) as db:
                proofs = db.execute("SELECT count(*) FROM walk_proofs WHERE path LIKE 'some:files/%'").fetchone()[0]
                self.assertEqual(proofs, len(old))

            mtime = folder.stat().st_mtime_ns
            st = item.stat()
            item.write_bytes(b"new")
            os.utime(item, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertEqual(folder.stat().st_mtime_ns, mtime)
            with closing(sqlite3.connect(dbpath)) as db:
                db.execute("UPDATE metadata SET observed=1 WHERE path=? AND kind=1", (folder.name,))
                db.commit()
            def refreshed():
                return self.directory(reader, 4)["item0"]["qid_version"] != old["item0"]["qid_version"]
            self.assertTrue(wait_for(refreshed))
            self.assertEqual(self.stats(proxy)["metadata_stamp_checks"], "2")
            self.assertEqual(self.stats(proxy)["metadata_stamp_hits"], "1")
            reader.walk(4, 5, ["item0"])
            reader.open(5)
            self.assertEqual(reader.read(5, 0, 3), b"new")

    def test_expired_verified_read_replies_while_its_background_stat_is_held(self):
        target = self.origin({"file": b"old"})
        with self.proxy(target, "--stat-expiry", "1s") as proxy, self.client(proxy) as reader:
            reader.walk(1, 3, ["file"])
            reader.open(3)
            self.assertEqual(reader.read(3, 0, 3), b"old")
            time.sleep(1.05)
            target.files["file"].data = b"updated"
            target.hold = Tstat
            self.assertEqual(reader.read(3, 0, 7), b"old")
            target.held(1)
            self.assertEqual(reader.read(3, 1, 1), b"l")
            self.assertEqual(reader.stat(3)["length"], 3)
            self.assertEqual(target.read_count("file"), 1)
            target.hold = None
            target.release(None)
            self.assertTrue(wait_for(lambda: reader.read(3, 0, 7) == b"updated"))

    def test_revised_directory_serves_previous_listing_while_rescan_is_held(self):
        target = self.origin({"file": b"x"})
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            old = self.directory(reader)
            self.wait_for_listing("")
            target.files[""].version = 123
            target.files["new"] = MockNode(b"new", path_id=15)
            target.hold = Tread
            self.assertEqual(self.directory(reader), old)
            target.held(1)
            target.hold = None
            target.release(0)
            self.assertTrue(wait_for(lambda: "new" in self.directory(reader)))

    def test_cold_byte_fill_uses_a_persisted_stat_and_verifies_the_fill(self):
        target = self.origin({"file": b"data"})
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            self.directory(reader)
            self.wait_for_listing("")
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            reader.walk(1, 3, ["file"])
            reader.open(3)
            self.assertEqual(reader.read(3, 0, 4), b"data")
            self.assertEqual(target.stat_count("file"), 1)
            self.assertEqual(target.read_count("file"), 1)

    def test_directory_changed_during_probe_retries_after_client_leaves(self):
        target = self.origin({"file": b"x"})
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            old = self.directory(reader)
            self.wait_for_listing("")
        target.hold = Tread
        with self.proxy(target) as proxy:
            with self.client(proxy) as reader:
                self.assertEqual(self.directory(reader), old)
            target.held(1)
            target.files[""].version = 303
            target.files["file"].data = b"longer"
            target.hold = None
            target.release(0)
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                def updated():
                    return db.execute("SELECT size FROM metadata WHERE path='file' AND kind=0").fetchone() == (6,)
                self.assertTrue(wait_for(updated))
            self.assertEqual(self.stats(proxy)["metadata_probes"], "2")

    def test_restart_serves_listing_and_children_while_one_directory_scan_is_held(self):
        files = {f"file{i:02}": b"same" for i in range(48)}
        target = self.origin(files)
        with self.proxy(target) as proxy, self.client(proxy) as first:
            before = self.directory(first)
            first.walk(1, 3, ["file01"])
            first.open(3)
            self.assertEqual(first.read(3, 0, 4), b"same")
        # The directory QID and the child's own QID stay unchanged.
        target.files["file01"].data = b"changed"
        del target.files["file47"]
        target.files["added"] = MockNode(b"new", path_id=800)
        reads = target.read_count("")
        stats = target.requests[Tstat]
        target.hold = Tread
        with self.proxy(target) as proxy:
            with self.client(proxy) as reader:
                self.assertEqual(self.directory(reader), before)
                target.held(1)
                for fid, name in enumerate(list(files)[:16], 10):
                    reader.walk(1, fid, [name])
                    self.assertEqual(reader.stat(fid), before[name])
                    reader.rpc(Tclunk, u32(fid))
            with self.client(proxy) as reader:
                self.assertEqual(self.directory(reader), before)
                self.assertEqual(target.read_count(""), reads + 1)
                self.assertEqual(target.requests[Tstat], stats)
                reader.walk(1, 3, ["file01"])
                target.hold = None
                target.release(0)
                self.assertTrue(wait_for(lambda: reader.stat(3)["length"] == 7))
                after = self.directory(reader)
                self.assertIn("added", after)
                self.assertNotIn("file47", after)
                self.assertEqual(after["file01"]["length"], 7)
                self.assertEqual(target.read_count(""), reads + 2)  # one page and EOF
                self.assertEqual(target.requests[Tstat], stats + 1)  # directory revision only
                reader.open(3)
                self.assertEqual(reader.read(3, 0, 7), b"changed")

    def test_expired_stat_returns_original_wire_and_refreshes_after_clunk(self):
        target = self.origin({"file": b"x"})
        with self.proxy(target, "--stat-expiry", "1s") as proxy, self.client(proxy) as reader:
            reader.walk(1, 3, ["file"])
            old = reader.rpc(Tstat, u32(3))
            time.sleep(1.05)
            target.files["file"].data = b"longer"
            target.files["file"].version = 120
            target.hold = Tstat
            self.assertEqual(reader.rpc(Tstat, u32(3)), old)
            target.held(1)
            reader.walk(3, 4, [])
            reader.rpc(Tclunk, u32(3))
            self.assertEqual(reader.rpc(Tstat, u32(4)), old)
            target.hold = None
            target.release(None)
            self.assertTrue(wait_for(lambda: reader.stat(4)["length"] == 6))
            self.assertEqual(reader.stat(4)["qid_version"], 120)
            self.assertEqual(target.stat_count("file"), 2)

    def test_scopes_and_zero_expiry_require_an_authoritative_stat(self):
        target = self.origin({"file": b"x"})
        with self.proxy(target) as proxy, self.client(proxy) as first:
            first.walk(1, 3, ["file"])
            self.assertEqual(first.stat(3)["length"], 1)
            target.files["file"].data = b"renewed"
            with self.client(proxy, "another") as other:
                other.walk(1, 3, ["file"])
                self.assertEqual(other.stat(3)["length"], 7)
        with self.proxy(target, "--stat-expiry", "0") as proxy, self.client(proxy) as first:
            first.walk(1, 3, ["file"])
            self.assertEqual(first.stat(3)["length"], 7)
            self.assertEqual(target.stat_count("file"), 3)

    def test_requested_stat_from_a_partial_listing_survives_restart(self):
        target = self.origin({name: b"x" for name in "abcdef"})
        options = ("--metadata-readahead", "120")
        with self.proxy(target, *options) as proxy, self.client(proxy) as reader:
            reader.walk(1, 2, [])
            reader.open(2)
            self.assertTrue(reader.read(2, 0, 100))
            reader.walk(1, 3, ["a"])
            expected = reader.rpc(Tstat, u32(3))
            self.assertEqual(target.stat_count("a"), 0)
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT 1 FROM metadata WHERE path='a' AND kind=0").fetchone()))
        with self.proxy(target, *options) as proxy, self.client(proxy) as reader:
            target.hold = Tstat
            reader.walk(1, 3, ["a"])
            self.assertEqual(reader.rpc(Tstat, u32(3)), expected)
            target.held(1)
            target.hold = None
            target.release(None)

    def test_independent_changed_directories_refresh_in_parallel_once_each(self):
        target = self.origin({"A": MockNode(is_dir=True), "B": MockNode(is_dir=True),
                              "A/file": b"a", "B/file": b"b"})
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            for fid, folder in enumerate(("A", "B"), 10):
                reader.walk(1, fid, [folder])
                self.assertEqual(self.directory(reader, fid)["file"]["length"], 1)
            # A speculative listing can be queued for publication when its
            # client reaches EOF. Wait for both rows before killing the proxy.
            with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
                self.assertTrue(wait_for(lambda: db.execute(
                    "SELECT count(*) FROM metadata WHERE path IN ('A','B') AND kind=1").fetchone() == (2,)))
        reads = [target.read_count(folder) for folder in ("A", "B")]
        target.files["A/file"].data = b"alpha"
        target.files["B/file"].data = b"beta"
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            target.hold = Tread
            for fid, folder in enumerate(("A", "B"), 10):
                reader.walk(1, fid, [folder])
                self.assertEqual(self.directory(reader, fid)["file"]["length"], 1)
                reader.walk(fid, fid + 10, ["file"])
            target.held(2)
            target.hold = None
            target.release(0)
            target.release(0)
            self.assertTrue(wait_for(lambda: [reader.stat(fid)["length"] for fid in (20, 21)] == [5, 4]))
            self.assertEqual([target.read_count(folder) for folder in ("A", "B")], [n + 2 for n in reads])

    def test_small_frames_and_zero_versions_survive_a_failed_partial_rescan(self):
        class FailsMidway(GateServer):
            fail = False

            def _handle(self, kind, tag, payload, fids):
                if kind == Tread and self.fail and int.from_bytes(payload[4:12], "little") > 0:
                    self.fail = False
                    return frame(Rerror, tag, s9("interrupted"))
                return super()._handle(kind, tag, payload, fids)

        files = {f"file{i:03}": MockNode(b"x", version=0) for i in range(250)}
        target = self.stack.enter_context(FailsMidway(files, max_msize=256, latency_ms=0))
        target.files[""].version = 0
        target.hold = None
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            old = self.directory(reader, count=232)
            self.assertGreater(target.read_count(""), 64)
            self.wait_for_listing("")
        target.files["file249"].data = b"updated"
        target.fail = True
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            self.assertEqual(self.directory(reader, count=232), old)
            self.assertTrue(wait_for(lambda: not target.fail))
            self.assertEqual(self.directory(reader, count=232), old)
            reader.walk(1, 3, ["file249"])
            self.assertTrue(wait_for(lambda: reader.stat(3)["length"] == 7, timeout=5))
            self.assertEqual(target.stat_count("file249"), 0)

    def test_invalidate_fences_scan_and_removes_persisted_walks(self):
        target = self.origin({"file": b"x"})
        with self.proxy(target) as proxy, self.client(proxy) as first:
            self.directory(first)
            first.walk(1, 3, ["file"])
            first.stat(3)
            # The restart below holds all reads and needs a committed listing.
            self.wait_for_listing("")
        with self.proxy(target) as proxy, self.client(proxy) as reader:
            target.hold = Tread
            self.assertIn("file", self.directory(reader))
            target.held(1)
            proxy.proc.stdin.write("invalidate file\n")
            proxy.proc.stdin.flush()
            for line in proxy.proc.stderr:
                if line.rstrip() == "invalidated file":
                    break
            del target.files["file"]
            target.hold = None
            target.release(0)
            self.assertTrue(wait_for(lambda: target.stat_count("") == 1))
            reader.walk(1, 4, [])
            with self.assertRaises(P9Error):
                reader.walk(4, 5, ["file"])
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM metadata WHERE path='file' OR kind=1").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT count(*) FROM walk_proofs WHERE path='file'").fetchone(), (0,))
