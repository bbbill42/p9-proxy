"""Verify on-demand import against a real standalone server."""
import hashlib
import os
import sqlite3
import struct
import tempfile
import threading
import unittest
from contextlib import ExitStack, closing
from pathlib import Path

from p9_testlib import (
    MockP9Server, P9Client, P9Error, ProxyProcess, StandaloneLink, Tattach, Tclunk, Tread,
    u32, wait_for,
)

MIB = 1024 * 1024
SOURCE_TIME = 1_600_000_000


class ImportLink(StandaloneLink):
    def __init__(self, port):
        super().__init__(port, latency_ms=0)
        self.hashes = []
        self.hold = 0
        self.held = threading.Event()
        self.release = threading.Event()

    def _handle(self, kind, tag, payload, fids):
        if kind == Tattach and b"p9-proxy.file-sha256.v1:" in payload:
            fids["checksum"] = int.from_bytes(payload[:4], "little")
        if kind == Tread and int.from_bytes(payload[:4], "little") == fids.get("checksum"):
            with self._lock:
                self.hashes.append(struct.unpack_from("<QI", payload, 4))
                hold = len(self.hashes) == self.hold
            if hold:
                self.held.set()
                self.release.wait(5)
        return super()._handle(kind, tag, payload, fids)


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.tree = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.index = self.root / ".p9-proxy-meta/index.sqlite"
        self.name = "episode: director's cut.mkv"
        self.mirror = self.root / self.name
        self.source = self.tree / self.name
        self.data = b"a" * MIB + b"b" * MIB + b"last block"
        self.source.write_bytes(self.data)
        os.utime(self.source, (SOURCE_TIME, SOURCE_TIME))
        self.mirror.write_bytes(self.data)
        self.origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", self.tree]))
        self.link = self.stack.enter_context(ImportLink(self.origin.port))
        self.stack.callback(self.link.release.set)

    def start(self, target=None):
        return self.stack.enter_context(ProxyProcess(["--root", self.root,
                                                    f"127.0.0.1:{(target or self.link).port}"]))

    def reader(self, proxy, name=None, user="test", listing=False):
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", proxy.port, timeout=3)))
        client.version()
        client.attach(uname=user, aname="media:one")
        if listing:
            client.walk(1, 3, [])
            client.open(3)
            self.assertIn(self.name, [row["name"] for row in client.readdir(3, 8000)])
            client.rpc(Tclunk, u32(3))
        client.walk(1, 2, [name or self.name])
        client.open(2)
        return client

    def ranges(self):
        with closing(sqlite3.connect(self.index)) as db:
            return db.execute("SELECT start,end FROM ranges ORDER BY start").fetchall()

    def scanning(self, proxy):
        proxy.proc.stdin.write("list active\n")
        proxy.proc.stdin.flush()
        _, count = proxy.proc.stdout.readline().split()
        jobs = [proxy.proc.stdout.readline() for _ in range(int(count))]
        return any(job.lstrip().startswith("scan ") and self.name in job for job in jobs)

    def test_matching_size_and_whole_second_mtime_skip_checksums(self):
        self.mirror.write_bytes(b"x" * len(self.data))
        os.utime(self.mirror, ns=(self.mirror.stat().st_atime_ns, SOURCE_TIME * 10**9 + 987654321))
        original = self.mirror.stat()
        proxy = self.start()
        reader = self.reader(proxy, listing=True)
        before = proxy.stats()["bytes_read_from_server"]
        self.assertEqual(reader.read(2, MIB, 4), b"xxxx")
        self.assertTrue(wait_for(lambda: proxy.stats()["imported_files"] == "1"))
        self.assertEqual(self.ranges(), [(0, len(self.data))])
        self.assertEqual(self.link.hashes, [])
        self.assertEqual(proxy.stats()["bytes_read_from_server"], before)
        self.assertEqual(self.mirror.stat().st_ctime_ns, original.st_ctime_ns)
        with closing(sqlite3.connect(self.index)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM block_hashes").fetchone(), (0,))
        proxy.proc.terminate()
        proxy.proc.wait(5)
        proxy = self.start()
        self.assertEqual(self.reader(proxy).read(2, 0, 4), b"xxxx")
        self.assertEqual(self.link.hashes, [])
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")

    def test_matching_mtime_alone_does_not_authorize_a_different_size(self):
        self.mirror.write_bytes(b"xxxx")
        os.utime(self.mirror, (SOURCE_TIME, SOURCE_TIME))
        proxy = self.start()
        self.assertEqual(self.reader(proxy).read(2, 0, 4), b"aaaa")
        self.assertEqual(self.link.hashes, [])
        self.assertEqual(self.mirror.read_bytes(), b"xxxx")

    def test_seek_first_then_background_import_survives_clunk_and_restart(self):
        self.link.hold = 2
        proxy = self.start()
        reader = self.reader(proxy, listing=True)
        original = self.mirror.stat()
        self.assertEqual(self.link.hashes, [])
        self.assertEqual(reader.read(2, MIB + 3, 7), b"b" * 7)
        self.assertTrue(self.link.held.wait(1))
        self.assertEqual(self.link.hashes[0], (32, 32))
        self.assertEqual(self.ranges(), [(MIB, 2 * MIB)])
        self.assertEqual(self.mirror.stat().st_mtime_ns, original.st_mtime_ns)
        self.assertEqual(reader.read(2, MIB + 50, 3), b"bbb")
        reader.rpc(Tclunk, u32(2))
        self.link.release.set()
        self.assertTrue(wait_for(lambda: proxy.stats()["imported_files"] == "1"))
        self.assertEqual(self.ranges(), [(0, len(self.data))])
        self.assertEqual(sum(n for _, n in self.link.hashes), 3 * 32)
        self.assertEqual(proxy.stats()["imported_bytes"], str(len(self.data)))
        self.assertEqual(proxy.stats()["cached_bytes_written"], "0")
        self.assertEqual(proxy.stats()["readahead_bytes"], "0")
        self.assertEqual(original.st_ino, self.mirror.stat().st_ino)
        self.assertEqual(self.mirror.stat().st_mtime_ns, SOURCE_TIME * 10**9)
        self.assertEqual(self.mirror.stat().st_atime_ns, original.st_atime_ns)
        with closing(sqlite3.connect(self.index)) as db:
            self.assertEqual(db.execute("SELECT start,end,sha256 FROM block_hashes ORDER BY start").fetchall(),
                             [(i, min(i + MIB, len(self.data)), hashlib.sha256(self.data[i:i+MIB]).digest())
                              for i in range(0, len(self.data), MIB)])
        proxy.proc.terminate()
        proxy.proc.wait(5)
        before = self.link.hashes.copy()
        proxy = self.start()
        self.assertEqual(self.reader(proxy).read(2, 2 * MIB, 100), b"last block")
        self.assertEqual(self.link.hashes, before)
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")

    def test_first_read_crossing_a_block_boundary_checks_both_blocks(self):
        self.link.hold = 2
        proxy = self.start()
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, MIB - 3, 8), b"aaabbbbb")
        self.assertTrue(self.link.held.wait(1))
        self.assertEqual(self.link.hashes[0], (0, 64))
        self.assertEqual(self.ranges(), [(0, 2 * MIB)])
        self.link.release.set()
        self.assertTrue(wait_for(lambda: proxy.stats()["imported_files"] == "1"))
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")

    def test_restart_continues_around_already_imported_blocks(self):
        self.link.hold = 2
        proxy = self.start()
        self.assertEqual(self.reader(proxy).read(2, MIB + 4, 3), b"bbb")
        self.assertTrue(self.link.held.wait(1))
        proxy.proc.terminate()
        proxy.proc.wait(5)
        self.link.release.set()
        self.assertEqual(self.ranges(), [(MIB, 2 * MIB)])
        proxy = self.start()
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, MIB + 4, 3), b"bbb")
        self.assertEqual(len(self.link.hashes), 2)
        self.assertEqual(reader.read(2, 2 * MIB, 4), b"last")
        self.assertTrue(wait_for(lambda: proxy.stats()["imported_files"] == "1"))
        self.assertEqual(self.link.hashes[2:], [(64, 32), (0, 32)])
        self.assertEqual(self.ranges(), [(0, len(self.data))])
        self.assertEqual(proxy.stats()["imported_bytes"], str(len(self.data) - MIB))
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")
        proxy.proc.stdin.write(f"stats {self.name}\n")
        proxy.proc.stdin.flush()
        self.assertIn("verified bytes (imported)", proxy.proc.stdout.readline())

    def test_third_reader_can_import_while_two_files_are_scanning(self):
        proxy = self.start()
        for i in range(2):
            name = f"other file {i}"
            for directory in (self.tree, self.root):
                (directory / name).write_bytes(self.data)
            os.utime(self.tree / name, (SOURCE_TIME, SOURCE_TIME))
            self.link.held.clear()
            self.link.hold = 2 * (i + 1)
            self.assertEqual(self.reader(proxy, name).read(2, 0, 4), b"aaaa")
            self.assertTrue(self.link.held.wait(1))
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, 0, 4), b"aaaa")
        self.assertEqual(reader.stat(2)["length"], len(self.data))
        self.assertEqual(len(self.link.hashes), 4)
        self.link.release.set()
        self.assertTrue(wait_for(lambda: proxy.stats()["imported_files"] == "3"))
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")

    def test_lost_ranges_do_not_move_public_file_into_staging(self):
        self.mirror.unlink()
        self.source.write_bytes(b"contents")
        proxy = self.start()
        self.assertEqual(self.reader(proxy).read(2, 0, 8), b"contents")
        proxy.wait_cache_writes()
        proxy.proc.terminate()
        proxy.proc.wait(5)
        with closing(sqlite3.connect(self.index)) as db:
            db.execute("DELETE FROM ranges")
            db.execute("DELETE FROM block_hashes")
            db.commit()
        proxy = self.start()
        self.assertEqual(self.mirror.read_bytes(), b"contents")
        self.assertEqual(self.reader(proxy).read(2, 1, 2), b"on")
        self.assertTrue(wait_for(lambda: proxy.stats()["imported_files"] == "1"))
        self.assertEqual(self.ranges(), [(0, 8)])
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")

    def test_surviving_hashes_recover_irregular_fill_boundaries_on_an_ordinary_server(self):
        self.mirror.unlink()
        data = b"previously downloaded data"
        server = self.stack.enter_context(MockP9Server({self.name: data}, latency_ms=0))
        proxy = self.start(server)
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, 0, 3), data[:3])
        self.assertEqual(reader.read(2, 9, len(data)), data[9:])
        proxy.wait_cache_writes()
        proxy.proc.terminate()
        proxy.proc.wait(5)
        with closing(sqlite3.connect(self.index)) as db:
            self.assertEqual(db.execute("SELECT start,end FROM block_hashes ORDER BY start").fetchall(),
                             [(0, 9), (9, len(data))])
            db.execute("DELETE FROM ranges")
            db.commit()
        before = server.read_count(self.name)
        proxy = self.start(server)
        self.assertEqual(self.reader(proxy).read(2, 3, 15), data[3:18])
        self.assertEqual(server.read_count(self.name), before)
        self.assertEqual(proxy.stats()["imported_files"], "1")
        self.assertEqual(self.ranges(), [(0, len(data))])

    def test_background_scan_yields_to_a_seek_and_shares_work_across_readers(self):
        self.link.hold = 2
        for path in (self.source, self.mirror):
            with path.open("wb") as out:
                out.truncate(38 * MIB)
                out.seek(37 * MIB)
                out.write(b"seek")
        os.utime(self.source, (SOURCE_TIME, SOURCE_TIME))
        proxy = self.start()
        first = self.reader(proxy)
        second = self.reader(proxy)
        self.assertEqual(first.read(2, 0, 4), bytes(4))
        self.assertTrue(self.link.held.wait(1))
        self.assertEqual(first.read(2, 37 * MIB, 4), b"seek")
        self.assertEqual(second.read(2, 37 * MIB, 4), b"seek")
        self.assertEqual(second.stat(2)["length"], 38 * MIB)
        self.assertEqual(len(self.link.hashes), 2)
        self.link.release.set()
        self.assertTrue(wait_for(lambda: proxy.stats()["imported_files"] == "1"))
        self.assertEqual(self.link.hashes[2], (37 * 32, 32))
        self.assertEqual(sum(n for _, n in self.link.hashes), 38 * 32)
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")

    def test_replacing_candidate_during_first_check_does_not_adopt_replacement(self):
        self.link.hold = 1
        proxy = self.start()
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, 0, 4), b"aaaa")
        self.assertTrue(self.link.held.wait(1))
        other = self.root / "replacement"
        other.write_bytes(b"z" * len(self.data))
        os.replace(other, self.mirror)
        self.link.release.set()
        self.assertTrue(wait_for(lambda: not self.scanning(proxy)))
        self.assertEqual(reader.read(2, 4, 4), b"aaaa")
        self.assertEqual(proxy.stats()["imported_bytes"], "0")
        self.assertEqual(self.mirror.read_bytes(), b"z" * len(self.data))

    def test_mismatch_revokes_optimistic_reads_and_buffered_bytes_across_fids(self):
        self.link.hold = 1
        self.mirror.write_bytes(b"x" * len(self.data))
        original = self.mirror.stat()
        proxy = self.start()
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, 5, 8), b"x" * 8)
        self.assertTrue(self.link.held.wait(1))
        self.assertEqual(reader.read(2, 13, 8), b"x" * 8)
        other = self.reader(proxy)
        self.assertEqual(other.read(2, MIB, 8), b"x" * 8)
        self.assertEqual(self.ranges(), [])
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")
        self.link.release.set()
        self.assertTrue(wait_for(lambda: proxy.stats()["import_mismatches"] == "1"))
        with self.assertRaisesRegex(P9Error, "Input/output error"):
            reader.read(2, 21, 8)
        with self.assertRaisesRegex(P9Error, "Input/output error"):
            other.read(2, MIB + 8, 8)
        self.assertEqual(proxy.stats()["imported_bytes"], "0")
        self.assertEqual(self.ranges(), [])
        self.assertEqual(self.mirror.stat().st_mtime_ns, original.st_mtime_ns)
        self.assertEqual(self.reader(proxy).read(2, 5, 8), b"a" * 8)
        proxy.wait_cache_writes()
        self.assertEqual(self.mirror.read_bytes(), b"x" * len(self.data))

    def test_invalidation_cancels_background_publication_and_preserves_mirror(self):
        self.link.hold = 2
        proxy = self.start()
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, 0, 8), b"a" * 8)
        self.assertTrue(self.link.held.wait(1))
        proxy.proc.stdin.write(f"invalidate {self.name}\n")
        proxy.proc.stdin.flush()
        self.assertTrue(wait_for(lambda: proxy.stats()["invalidations"] == "1"))
        self.assertEqual(self.ranges(), [])
        self.link.release.set()
        self.assertTrue(wait_for(lambda: self.link.read_sizes[64] == 1))
        self.assertEqual(self.mirror.read_bytes(), self.data)
        self.assertEqual(self.ranges(), [])
        self.assertEqual(proxy.stats()["imported_files"], "0")

    def test_late_mismatch_is_remembered_after_restart(self):
        self.link.hold = 2
        self.mirror.write_bytes(self.data[:MIB] + b"x" * (len(self.data) - MIB))
        proxy = self.start()
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, 0, 4), b"aaaa")
        self.assertTrue(self.link.held.wait(1))
        self.assertEqual(reader.read(2, MIB, 4), b"xxxx")
        self.link.release.set()
        self.assertTrue(wait_for(lambda: proxy.stats()["import_mismatches"] == "1"))
        self.assertEqual(self.ranges(), [(0, MIB)])
        with self.assertRaisesRegex(P9Error, "Input/output error"):
            reader.read(2, 0, 4)
        proxy.proc.terminate()
        proxy.proc.wait(5)
        proxy = self.start()
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, 0, 4), b"aaaa")
        self.assertEqual(proxy.stats()["bytes_read_from_server"], "0")
        self.assertEqual(reader.read(2, MIB, 4), b"bbbb")
        self.assertEqual(len(self.link.hashes), 2)

    def test_changed_origin_cannot_supply_hashes_for_the_old_revision(self):
        self.link.hold = 2
        proxy = self.start()
        reader = self.reader(proxy)
        self.assertEqual(reader.read(2, 0, 4), b"aaaa")
        self.assertTrue(self.link.held.wait(1))
        self.source.write_bytes(b"z" * len(self.data))
        self.assertTrue(self.scanning(proxy))
        self.link.release.set()
        self.assertTrue(wait_for(lambda: not self.scanning(proxy)))
        self.assertEqual(reader.read(2, 0, 4), b"zzzz")
        self.assertEqual(reader.read(2, MIB, 4), b"zzzz")
        self.assertEqual(proxy.stats()["imported_bytes"], str(MIB))
        self.assertEqual(self.mirror.read_bytes(), self.data)

    def test_unrecognized_server_does_not_authorize_import(self):
        target = self.stack.enter_context(MockP9Server({self.name: b"x" * len(self.data)}, latency_ms=0))
        proxy = self.start(target)
        self.assertEqual(self.reader(proxy).read(2, 3, 7), b"x" * 7)
        self.assertEqual(proxy.stats()["imported_bytes"], "0")
        self.assertEqual(self.mirror.read_bytes(), self.data)

    def test_local_symlink_is_never_imported(self):
        self.mirror.unlink()
        self.mirror.symlink_to(self.source)
        proxy = self.start()
        self.assertEqual(self.reader(proxy).read(2, 0, 4), b"aaaa")
        self.assertEqual(self.link.hashes, [])
        self.assertEqual(proxy.stats()["imported_bytes"], "0")
        self.assertTrue(self.mirror.is_symlink())
