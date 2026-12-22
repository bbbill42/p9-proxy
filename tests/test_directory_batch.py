import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch

from p9_testlib import (
    MockNode, MockP9Server, P9Client, P9Error, ProxyProcess, Rclunk, Rerror, Rflush,
    Ropen, Rread, Rstat, Tclunk, Tflush, Topen, Tread, Tstat, Tversion, Twalk, Twrite,
    frame, parse_rread, recv_frame, send_frame, u16, u32, u64, wait_for,
)
from test_cache_channels import FileServer, GateServer


class DirectoryBatchTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

    def start(self, target, *args, cache=False, msize=8192, version="9P2000"):
        self.stack.enter_context(target)
        options = list(args)
        if cache:
            options += ["--root", self.stack.enter_context(tempfile.TemporaryDirectory())]
        proxy = self.stack.enter_context(ProxyProcess([*options, f"127.0.0.1:{target.port}"]))
        self.proxy = proxy
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", proxy.port)))
        self.negotiated = client.version(msize, version)
        client.attach()
        return client

    def directory(self, client):
        client.walk(1, 2, [])
        client.open(2)

    def list_page(self, client):
        self.directory(client)
        self.assertTrue(client.read(2, 0, 8000))
        client.rpc(Tclunk, u32(2))

    def scan(self, client, count, root=1):
        client.walk(root, 2, [])
        client.open(2)
        try:
            return list(client.readdir(2, count, fill_buffer=True))
        finally:
            client.rpc(Tclunk, u32(2))

    def blocked_standalone(self):
        if sys.platform != "linux":
            self.skipTest("uses a Linux filesystem fault-injection shim")
        fixture = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = fixture / "slow_directory.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_directory.c")),
                        "-o", str(shim)], check=True)
        export = fixture / "export"
        large = export / "large"
        small = export / "small"
        large.mkdir(parents=True)
        small.mkdir()
        (large / "blocked-entry").touch()
        (small / "visible").touch()
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_DIRECTORY_GATE=str(fixture)):
            origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        return origin, fixture

    def test_small_directory_finishes_while_standalone_holds_large_prefetch(self):
        origin, gate = self.blocked_standalone()
        proxy = self.stack.enter_context(ProxyProcess(
            ["--root", str(gate / "cache"), "--metadata-depth", "1", f"127.0.0.1:{origin.port}"]))
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", proxy.port, timeout=2)))
        client.version()
        client.attach()
        client.walk(1, 3, ["large"])
        (gate / "hold").touch()
        try:
            client.open(3)  # The proxy immediately reads ahead on this fid.
            self.assertTrue(wait_for((gate / "held").exists))
            client.walk(1, 4, ["small"])
            self.assertEqual([row["name"] for row in self.scan(client, 8168, root=4)], ["visible"])
        finally:
            (gate / "hold").unlink()
        self.assertEqual([row["name"] for row in client.readdir(3, 8168)], ["blocked-entry"])
        client.rpc(Tclunk, u32(3))

    def test_eighth_directory_finishes_while_seven_prefetches_are_blocked(self):
        origin, gate = self.blocked_standalone()
        names = ["large"] + [f"large-{i}" for i in range(1, 7)]
        for name in names[1:]:
            directory = gate / "export" / name
            directory.mkdir()
            (directory / "blocked-entry").touch()
        proxy = self.stack.enter_context(ProxyProcess(
            ["--root", gate / "cache", f"127.0.0.1:{origin.port}"]))
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", proxy.port, timeout=2)))
        client.version()
        client.attach()

        def scanning():
            origin.proc.stdin.write("list active\n")
            origin.proc.stdin.flush()
            _, count = origin.proc.stdout.readline().split()
            jobs = [origin.proc.stdout.readline().split() for _ in range(int(count))]
            return {job[-1] for job in jobs if job[0] == "directory"}

        (gate / "hold").touch()
        try:
            for fid, name in enumerate(names, 3):
                client.walk(1, fid, [name])
                client.open(fid)
            self.assertTrue(wait_for(lambda: scanning() == set(names)), scanning())
            client.walk(1, 10, ["small"])
            self.assertEqual([row["name"] for row in self.scan(client, 8168, root=10)], ["visible"])
            self.assertEqual(scanning(), set(names))
        finally:
            (gate / "hold").unlink()
        for fid in range(3, 10):
            self.assertEqual([row["name"] for row in client.readdir(fid, 8168)], ["blocked-entry"])
            client.rpc(Tclunk, u32(fid))

    def test_standalone_flush_retires_a_pending_directory_read_tag(self):
        origin, gate = self.blocked_standalone()
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", origin.port, timeout=2)))
        client.version()
        client.attach()
        client.walk(1, 2, ["large"])
        client.open(2)
        (gate / "hold").touch()
        try:
            send_frame(client.sock, Tread, 100, u32(2) + u64(0) + u32(8168))
            self.assertTrue(wait_for((gate / "held").exists))
            self.assertEqual(client.rpc(Tflush, u16(100))[0], Rflush)
            self.assertEqual(client.rpc(Tstat, u32(1), tag=100)[0], Rstat)
            client.rpc(Tclunk, u32(2))
            client.walk(1, 2, ["small"])
            client.open(2)
            self.assertEqual([row["name"] for row in client.readdir(2, 8168)], ["visible"])
        finally:
            (gate / "hold").unlink()
        self.assertEqual(client.rpc(Tstat, u32(1), tag=100)[0], Rstat)

    def test_whole_records_iounit_rewind_and_eof(self):
        class Limited(MockP9Server):
            def _handle(self, kind, tag, payload, fids):
                if kind == Topen:
                    result = super()._handle(kind, tag, payload, fids)
                    return frame(Ropen, tag, result[7:-4] + u32(220))
                if kind == Tread:
                    count = struct.unpack_from("<I", payload, 12)[0]
                    if count > 220:
                        return frame(Rerror, tag, u16(6) + b"iounit")
                return super()._handle(kind, tag, payload, fids)

        files = {f"f{i}": b"x" for i in range(11)}
        target = Limited(files, latency_ms=3)
        client = self.start(target, msize=256)
        self.directory(client)
        rows = [target._stat_payload(name)[2:] for name in files]
        offset = 0
        for row in rows:
            self.assertEqual(client.read(2, offset, len(row)), row)
            offset += len(row)
        self.assertEqual(client.read(2, offset, 100), b"")
        self.assertEqual(target.read_count(""), 5)  # four pages plus upstream EOF
        self.assertEqual(client.read(2, 0, len(rows[0])), rows[0])
        with self.assertRaisesRegex(P9Error, "offset"):
            client.read(2, 3, 100)
        self.assertEqual(client.read(2, len(rows[0]), 2), b"")
        self.assertEqual(client.read(2, len(rows[0]), len(rows[1])), rows[1])

    def test_linux_short_reads_and_reopen_reuse_all_pages(self):
        names = [f"file-{i}" + "x" * (i % 11) for i in range(96)]
        for msize in (512, 128 * 1024 + 24):
            with self.subTest(msize=msize):
                target = MockP9Server(dict.fromkeys(names, b"x"), max_msize=msize, latency_ms=0)
                client = self.start(target, msize=msize)
                first = self.scan(client, msize - 24)
                self.assertEqual([entry["name"] for entry in first], names)
                reads = target.read_count("")
                if msize == 512:
                    self.assertGreater(reads, 2)
                else:
                    self.assertEqual(reads, 2)
                self.assertEqual(self.scan(client, msize - 24), first)
                self.assertEqual(target.read_count(""), reads)
                self.assertEqual(target.requests[Topen], 2)
                self.assertEqual(target.requests[Tclunk], 2)

    def test_reopen_checks_permissions_attachment_and_directory_revision(self):
        class Restricted(MockP9Server):
            deny = False

            def _handle(self, kind, tag, payload, fids):
                if kind == Topen and self.deny:
                    return frame(Rerror, tag, u16(6) + b"denied")
                return super()._handle(kind, tag, payload, fids)

        target = Restricted({"a": b"a"}, latency_ms=0)
        client = self.start(target)
        self.scan(client, 8192 - 24)
        target.deny = True
        client.walk(1, 2, [])
        with self.assertRaisesRegex(P9Error, "denied"):
            client.open(2)
        client.rpc(Tclunk, u32(2))
        target.deny = False
        client.attach(10, uname="other")
        self.scan(client, 8192 - 24, root=10)
        self.assertEqual(target.read_count(""), 4)
        target.files[""].version = 23
        target.files["b"] = MockNode(b"new", path_id=40)
        self.assertEqual([row["name"] for row in self.scan(client, 8192 - 24)], ["a", "b"])
        self.assertEqual(target.read_count(""), 6)

    def test_replay_expires_before_first_read_and_on_mutation(self):
        target = FileServer({"a": b"a"}, latency_ms=0)
        client = self.start(target, "--stat-expiry", "2s")
        self.scan(client, 8000)
        target.files["a"].data = b"updated"
        self.directory(client)
        self.assertEqual(client.read(2, 0, 0), b"")
        time.sleep(2.05)
        self.assertEqual(next(client.readdir(2, 8000))["length"], 7)
        client.rpc(Tclunk, u32(2))
        self.scan(client, 8000)
        other = self.stack.enter_context(closing(P9Client("127.0.0.1", self.proxy.port)))
        other.version()
        other.attach()
        other.walk(1, 3, ["a"])
        other.open(3, 1)
        other.rpc(Twrite, u32(3) + u64(7) + u32(1) + b"!")
        self.assertEqual(self.scan(client, 8000)[0]["length"], 8)

    def test_incomplete_or_unversioned_listings_are_refetched(self):
        for options, unversioned in [(["--metadata-readahead", "120"], None),
                                     (["--stat-expiry", "0"], None), ([], "b"), ([], "")]:
            with self.subTest(options=options, unversioned=unversioned):
                target = MockP9Server({name: b"x" for name in "abcdef"}, latency_ms=0)
                if unversioned is not None:
                    target.files[unversioned].version = 0
                client = self.start(target, *options)
                first = self.scan(client, 8000)
                before = target.read_count("")
                self.assertEqual(self.scan(client, 8000), first)
                self.assertGreater(target.read_count(""), before)

    def test_evicted_pages_cannot_be_replayed_as_a_shorter_directory(self):
        files = {"small": MockNode(is_dir=True), "many": MockNode(is_dir=True), "small/a": b"a"}
        files.update({f"many/entry{i:03}": b"x" for i in range(240)})
        target = MockP9Server(files, latency_ms=0, max_msize=256)
        client = self.start(target, msize=256)
        client.walk(1, 10, ["small"])
        client.walk(1, 11, ["many"])
        small = self.scan(client, 232, root=10)
        self.assertEqual(len(self.scan(client, 232, root=11)), 240)
        self.assertGreater(target.read_count("many"), 64)
        self.assertEqual(self.scan(client, 232, root=10), small)
        self.assertEqual(target.read_count("small"), 4)
        before = target.read_count("many")
        self.assertEqual(len(self.scan(client, 232, root=11)), 240)
        self.assertGreater(target.read_count("many"), before)

    def test_repeated_stat_uses_exact_fid_reply_and_clunk_error_retires_it(self):
        class ClunkError(FileServer):
            def _handle(self, kind, tag, payload, fids):
                reply = super()._handle(kind, tag, payload, fids)
                if kind == Tclunk:
                    return frame(Rerror, tag, u16(6) + b"closed")
                return reply

        target = ClunkError({"file": b"x"}, latency_ms=0)
        client = self.start(target)
        reply = client.rpc(Tstat, u32(1))
        self.assertEqual(client.rpc(Tstat, u32(1)), reply)
        client.walk(1, 3, [])
        self.assertEqual(client.rpc(Tstat, u32(3)), reply)
        self.assertEqual(target.stat_count(""), 1)
        with self.assertRaisesRegex(P9Error, "closed"):
            client.rpc(Tclunk, u32(3))
        with self.assertRaises(P9Error):
            client.stat(3)
        client.walk(1, 3, ["file"])
        self.assertEqual(client.stat(3)["length"], 1)
        client.open(3, 1)
        client.rpc(Twrite, u32(3) + u64(1) + u32(2) + b"yz")
        self.assertEqual(client.stat(3)["length"], 3)
        self.assertEqual(target.stat_count("file"), 2)

    def test_stat_started_before_mutation_cannot_repopulate_fid_cache(self):
        target = GateServer({"file": b"x"}, latency_ms=0)
        client = self.start(target)
        client.walk(1, 3, ["file"])
        client.walk(1, 4, ["file"])
        client.open(4, 1)
        old = target._stat_payload("file")
        target.hold = Tstat
        send_frame(client.sock, Tstat, 100, u32(3))
        target.held(1)
        client.rpc(Twrite, u32(4) + u64(1) + u32(2) + b"yz")
        target.hold = None
        target.release(None)
        self.assertEqual(recv_frame(client.sock), (Rstat, 100, old))
        self.assertEqual(client.stat(3)["length"], 3)
        self.assertEqual(client.stat(3)["length"], 3)
        self.assertEqual(target.stat_count("file"), 2)

    def test_small_client_pages_and_large_upstream_pages(self):
        class Recording(MockP9Server):
            def _handle(self, kind, tag, payload, fids):
                response = super()._handle(kind, tag, payload, fids)
                if kind == Tversion:
                    self.offer = struct.unpack_from("<I", payload)[0]
                elif kind == Topen:
                    return frame(Ropen, tag, response[7:-4] + u32(1500))
                elif kind == Tread:
                    self.counts.append(struct.unpack_from("<I", payload, 12)[0])
                return response

        names = [f"file{i:02}" for i in range(40)]
        target = Recording({name: b"x" for name in names}, max_msize=2048)
        target.counts = []
        client = self.start(target, msize=256)
        self.assertEqual(self.negotiated, (256, "9P2000"))
        self.assertGreater(target.offer, 2048)
        client.walk(1, 2, [])
        self.assertEqual(struct.unpack_from("<I", client.open(2), 13)[0], 232)
        offset = 0
        data = bytearray()
        while page := client.read(2, offset, 4096):
            self.assertLessEqual(len(page), 232)
            data.extend(page)
            offset += len(page)
        self.assertEqual(data, b"".join(target._stat_payload(name)[2:] for name in names))
        self.assertEqual(target.counts, [1500, 1500, 1500])
        # Renegotiation clears the split limits and honors a smaller target.
        self.assertEqual(client.version(8192), (2048, "9P2000"))

    def test_large_bulk_fill_and_oversized_stat_on_small_client(self):
        long_name = "x" * 225
        data = bytes(range(250)) * 2
        target = MockP9Server({long_name: data}, max_msize=4096)
        client = self.start(target, cache=True, msize=256)
        client.walk(1, 3, [long_name])
        with self.assertRaisesRegex(P9Error, "reply too large"):
            client.stat(3)
        client.open(3)
        # The larger private validation reply and fill are both usable.
        offset = 0
        while offset < len(data):
            chunk = client.read(3, offset, 9999)
            self.assertTrue(0 < len(chunk) <= 245)
            self.assertEqual(chunk, data[offset:offset + len(chunk)])
            offset += len(chunk)
        self.assertEqual(target.read_count(long_name), 1)
        self.assertEqual(client.stat(1)["qid_type"], 0x80)

    def test_other_dialects_and_transparent_mode_keep_the_client_offer(self):
        class Offers(MockP9Server):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tversion:
                    self.offered = struct.unpack_from("<I", payload)[0]
                return super()._handle(kind, tag, payload, fids)

        for args, version in [([], "9P2000.L"), (["--data-connections", "0"], "9P2000"),
                              (["--metadata-readahead", "0"], "9P2000")]:
            with self.subTest(args=args, version=version):
                target = Offers({}, latency_ms=0)
                self.start(target, *args, msize=256, version=version)
                self.assertEqual(target.offered, 256)

    def test_listing_stats_are_exact_scoped_and_revision_checked(self):
        target = MockP9Server({"first": b"a", "alias": MockNode(b"a", path_id=2),
                               "zero": MockNode(b"0", version=0)})
        client = self.start(target)
        self.list_page(client)
        for name in ("first", "alias", "zero"):
            client.walk(1, 3, [name])
            self.assertEqual(client.rpc(Tstat, u32(3)), (Rstat, target._stat_payload(name)))
            client.rpc(Tclunk, u32(3))
        self.assertEqual(target.stat_count("first"), 0)
        self.assertEqual(target.stat_count("alias"), 0)
        self.assertEqual(target.stat_count("zero"), 1)
        client.attach(10, uname="other", aname="tree")
        client.walk(10, 3, ["first"])
        client.stat(3)
        self.assertEqual(target.stat_count("first"), 1)
        client.rpc(Tclunk, u32(3))
        client.walk(1, 4, ["first"])
        target.files["first"].version = 9
        # An in-place walk must reach the target and reveal the new version.
        client.walk(1, 3, [])
        client.walk(3, 3, ["first"])
        self.assertEqual(client.stat(3)["qid_version"], 9)
        self.assertEqual(target.stat_count("first"), 2)
        self.assertEqual(client.stat(4)["qid_version"], 9)
        self.assertEqual(target.stat_count("first"), 3)

    def test_transparent_dialect_and_zero_expiry(self):
        for options, version in [(["--data-connections", "0"], "9P2000"),
                                 ([], "9P2000.u"), (["--stat-expiry", "0"], "9P2000")]:
            with self.subTest(options=options, version=version):
                target = MockP9Server({"a": b"a", "b": b"b"})
                client = self.start(target, *options, version=version)
                self.directory(client)
                a = target._stat_payload("a")[2:]
                b = target._stat_payload("b")[2:]
                self.assertEqual(client.read(2, 0, len(a)), a)
                self.assertEqual(client.read(2, len(a), len(b)), b)
                self.assertEqual(client.read(2, len(a + b), len(b)), b"")
                self.assertEqual(target.read_count(""), 2 if "--stat-expiry" in options else 3)
                client.walk(1, 3, ["a"])
                client.stat(3)
                self.assertEqual(target.stat_count("a"), 1)

    def test_late_directory_page_does_not_refresh_an_old_snapshot(self):
        target = MockP9Server({"file": b"x"})
        client = self.start(target, "--stat-expiry", "1s")
        self.directory(client)
        time.sleep(1.05)
        target.files["file"].data = b"new length"
        self.assertTrue(client.read(2, 0, 8000))
        client.walk(1, 3, ["file"])
        self.assertEqual(client.stat(3)["length"], 10)
        self.assertEqual(target.stat_count("file"), 1)

    def test_directory_budget_is_reused_when_a_window_is_released(self):
        class CountReads(MockP9Server):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tread:
                    self.calls.append(struct.unpack("<IQI", payload))
                return super()._handle(kind, tag, payload, fids)

        target = CountReads({"a": b"a", "b": b"b", "c": b"c"})
        target.calls = []
        a, b, c = [target._stat_payload(name)[2:] for name in "abc"]
        window = len(a + b + c)
        client = self.start(target, "--metadata-depth", "2", "--metadata-readahead", str(window))
        for fid in range(2, 5):
            client.walk(1, fid, [])
            client.open(fid)
        self.assertEqual(client.read(4, 0, len(a)), a)
        self.assertEqual(target.calls, [(2, 0, window), (3, 0, window), (4, 0, len(a))])
        client.rpc(Tclunk, u32(2))
        self.assertTrue(wait_for(lambda: (4, len(a), window) in target.calls))
        self.assertEqual(client.read(4, len(a), len(b)), b)
        self.assertEqual(client.read(4, len(a + b), len(c)), c)
        self.assertIn((4, len(a), window), target.calls)
        self.assertFalse(any(fid == 4 and offset == len(a + b) for fid, offset, count in target.calls))

    def test_flush_queued_and_inflight_directory_reads(self):
        target = GateServer({"file": b"x"})
        client = self.start(target, "--metadata-readahead", "0")
        self.directory(client)
        row = target._stat_payload("file")[2:]
        for tag, offset in [(100, 0), (101, len(row))]:
            send_frame(client.sock, Tread, tag, u32(2) + u64(offset) + u32(len(row)))
        target.held(1)
        self.assertEqual(client.rpc(Tflush, u16(101))[0], Rflush)
        self.assertEqual(client.rpc(Tstat, u32(1), tag=101)[0], Rstat)
        self.assertEqual(client.rpc(Tflush, u16(100))[0], Rflush)
        target.held(0)
        target.hold = None
        self.assertEqual(client.rpc(Tread, u32(2) + u64(0) + u32(100), tag=100),
                         (Rread, u32(len(row)) + row))

    def test_opens_pipeline_prefetch_and_populate_later_metadata_pages(self):
        files = {d: MockNode(is_dir=True) for d in ("left", "right")}
        names = [f"file{i:02}" for i in range(20)]
        for d in ("left", "right"):
            files.update({f"{d}/{name}": b"x" for name in names})
        target = GateServer(files, max_msize=256)
        client = self.start(target, "--metadata-depth", "2", msize=256)
        for fid, name in [(2, "left"), (3, "right")]:
            client.walk(1, fid, [name])
            client.open(fid)
        held = target.held(2)  # both opens initiated reads without any downstream Tread
        self.assertIs(held[0][0], held[1][0])
        target.hold = None
        for _ in held:
            target.release(0)
        # Four entries fit in a 245-byte payload, so the sixth read observes EOF.
        self.assertTrue(wait_for(lambda: target.read_count("left") == target.read_count("right") == 6))
        client.walk(1, 4, ["right", names[-1]])
        self.assertEqual(client.stat(4)["name"], names[-1])
        self.assertEqual(target.stat_count("right/" + names[-1]), 0)
        for fid, name in [(2, "left"), (3, "right")]:
            self.assertEqual([row["name"] for row in client.readdir(fid, 200)], names)
            self.assertEqual(target.read_count(name), 6)

    def test_private_tags_are_isolated_from_client_requests_and_flushes(self):
        target = GateServer({"file": b"x"})
        client = self.start(target)
        self.directory(client)
        private = target.held(1)[0][1]
        self.assertEqual(client.rpc(Tflush, u16(private))[0], Rflush)
        target.held(1)
        target.hold = Tstat
        send_frame(client.sock, Tstat, private, u32(1))
        held = target.held(2)
        self.assertEqual(len({tag for conn, tag in held}), 2)
        self.assertEqual(client.rpc(Tflush, u16(private))[0], Rflush)
        self.assertEqual(target.held(1)[0][1], private)
        target.hold = None
        self.assertEqual(client.rpc(Tstat, u32(1), tag=private)[0], Rstat)
        client.rpc(Tclunk, u32(2))
        target.held(0)
        client.walk(1, 2, ["file"])
        client.open(2)
        self.assertEqual(client.read(2, 0, 20), b"x")

    def test_buffered_metadata_is_available_while_next_page_is_blocked(self):
        names = [f"file{i:02}" for i in range(12)]
        target = GateServer({name: b"x" for name in names}, max_msize=256)
        client = self.start(target, msize=256)
        self.directory(client)
        target.held(1)
        target.release(0)
        target.held(1)
        row = target._stat_payload(names[0])[2:]
        self.assertEqual(client.read(2, 0, len(row)), row)
        client.walk(1, 3, [names[0]])
        self.assertEqual(client.stat(3)["name"], names[0])
        self.assertEqual(target.stat_count(names[0]), 0)
        client.rpc(Tclunk, u32(2))
        target.held(0)

    def test_prefetch_stops_at_its_byte_window_and_resumes_as_it_drains(self):
        target = GateServer({f"file{i:02}": b"x" for i in range(40)}, max_msize=256)
        client = self.start(target, "--metadata-readahead", "512", msize=256)
        self.directory(client)
        target.held(1)
        target.release(0)
        target.held(1)
        page = b"".join(target._stat_payload(f"file{i:02}")[2:] for i in range(4))
        target.release(len(page))
        client.stat(1)
        target.held(0)
        self.assertEqual(target.read_count(""), 2)
        self.assertEqual(client.read(2, 0, len(page)), page)
        target.held(1)
        self.assertEqual(target.read_count(""), 3)
        client.rpc(Tclunk, u32(2))

    def test_flushed_clunk_preserves_the_buffered_directory_cursor(self):
        class HoldClunk(GateServer):
            def _handle(self, kind, tag, payload, fids):
                if kind == self.hold == Tclunk:
                    return frame(Rclunk, tag)
                return super()._handle(kind, tag, payload, fids)

        target = HoldClunk({"a": b"a", "b": b"b"})
        target.hold = None
        client = self.start(target)
        self.directory(client)
        a, b = [target._stat_payload(name)[2:] for name in "ab"]
        self.assertEqual(client.read(2, 0, len(a)), a)
        target.hold = Tclunk
        send_frame(client.sock, Tclunk, 100, u32(2))
        target.held(1)
        self.assertEqual(client.rpc(Tflush, u16(100))[0], Rflush)
        self.assertEqual(client.read(2, len(a), len(b)), b)

    def test_cross_client_mutation_retires_listing_from_still_open_directory(self):
        target = FileServer({"file": b"x"})
        client = self.start(target)
        self.directory(client)
        other = self.stack.enter_context(closing(P9Client("127.0.0.1", self.proxy.port)))
        other.version()
        other.attach()
        other.walk(1, 3, ["file"])
        other.open(3, 1)
        other.rpc(Twrite, u32(3) + u64(0) + u32(3) + b"new")
        self.assertTrue(client.read(2, 0, 8000))
        client.walk(1, 3, ["file"])
        self.assertEqual(client.stat(3)["length"], 3)
        self.assertEqual(target.stat_count("file"), 1)

    def test_different_bulk_walks_overlap_and_all_files_warm(self):
        names = ["one", "two", "three", "four"]
        target = GateServer({name: name.encode() for name in names})
        target.hold = None
        # Exercise concurrent walks sharing a single bulk session.
        client = self.start(target, "--data-connections", "1", cache=True)
        self.list_page(client)
        for fid, name in enumerate(names, 3):
            client.walk(1, fid, [name])
            client.open(fid)
        target.hold = Twalk
        for fid in range(3, 7):
            send_frame(client.sock, Tread, fid + 100, u32(fid) + u64(0) + u32(40))
        held = target.held(4)
        self.assertEqual(len({sock for sock, tag in held}), 1)
        target.hold = None
        for _ in held:
            target.release(None)
        pending = dict(enumerate(names, 103))
        for _ in names:
            kind, tag, payload = recv_frame(client.sock)
            self.assertEqual((kind, parse_rread(payload)), (Rread, pending.pop(tag).encode()))
        for fid, name in enumerate(names, 3):
            self.assertEqual(client.read(fid, 0, 40), name.encode())
            self.assertEqual(target.read_count(name), 1)
            self.assertEqual(target.stat_count(name), 1)  # post-read validation only

    def test_late_listing_fill_cannot_adopt_a_post_write_generation(self):
        target = GateServer({"file": b"old"})
        target.hold = None
        client = self.start(target, cache=True)
        self.list_page(client)
        client.walk(1, 3, ["file"])
        client.open(3)
        target.hold = Tread
        send_frame(client.sock, Tread, 150, u32(3) + u64(0) + u32(3))
        target.held(1)
        client.walk(1, 4, ["file"])
        client.open(4, 1)
        client.rpc(Twrite, u32(4) + u64(0) + u32(3) + b"new")
        client.stat(4)  # same size, mtime and QID as the held read
        target.hold = None
        target.release(0)
        self.assertEqual(recv_frame(client.sock), (Rread, 150, u32(3) + b"old"))
        self.assertEqual(client.read(3, 0, 3), b"new")
        self.assertEqual(target.read_count("file"), 2)

    def test_multi_page_scan_through_proxy_to_standalone(self):
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        names = [f"entry{i:04}" for i in range(80)]
        for name in names:
            (root / name).write_bytes(name.encode())
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(root)]))
        proxy = self.stack.enter_context(ProxyProcess([f"127.0.0.1:{origin.port}"]))
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", proxy.port)))
        client.version(512)
        client.attach()
        self.directory(client)
        rows = list(client.readdir(2, 96))
        self.assertCountEqual([row["name"] for row in rows], names)
        for row in rows[::10]:
            client.walk(1, 3, [row["name"]])
            self.assertEqual(client.stat(3), row)
            client.rpc(Tclunk, u32(3))
