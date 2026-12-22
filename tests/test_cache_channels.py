import hashlib
import os
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch

from p9_testlib import (
    MockNode, MockP9Server, P9Client, ProxyProcess, Rattach, Rerror, Rflush,
    Ropen, Rread, Rstat, Rwrite, StandaloneLink, Tattach, Tauth, Tclunk, Tflush, Topen, Tread, Tstat, Tversion, Twalk,
    Twrite, frame, parse_rread, qid_bytes, read_string, recv_frame, s9, send_frame, u16, u32, u64, wait_for,
)


class FileServer(MockP9Server):
    """A target that can acknowledge writes without changing its stat fields."""
    def _handle(self, kind, tag, payload, fids):
        if kind == Twrite:
            fid, offset, count = struct.unpack_from("<IQI", payload)
            node = self.files[fids[fid]]
            node.data = node.data[:offset] + payload[16:16+count] + node.data[offset+count:]
            return frame(Rwrite, tag, u32(count))
        return super()._handle(kind, tag, payload, fids)


class GateServer(FileServer):
    """Hold selected replies while continuing to accept tagged requests."""
    def __init__(self, files, **server_options):
        super().__init__(files, **server_options)
        self.hold = Tread
        self.pending = {}
        self.seen = threading.Condition()
        self.last_stat_socket = None

    def _send_response(self, conn, kind, tag, payload, response):
        with self.seen:
            if kind == Tstat:
                self.last_stat_socket = conn
            if kind == self.hold:
                offset = struct.unpack_from("<Q", payload, 4)[0] if kind == Tread else None
                self.pending[conn, tag] = offset, response
                self.seen.notify_all()
                return
            if kind == Tflush:
                oldtag = struct.unpack("<H", payload)[0]
                self.pending.pop((conn, oldtag), None)
                self.seen.notify_all()
            conn.sendall(response)

    def held(self, count):
        with self.seen:
            if not self.seen.wait_for(lambda: len(self.pending) == count, 3):
                raise AssertionError(f"expected {count} pending, got {len(self.pending)}")
            return list(self.pending)

    def release(self, offset):
        with self.seen:
            for (conn, tag), (off, response) in list(self.pending.items()):
                if off == offset:
                    del self.pending[conn, tag]
                    conn.sendall(response)
                    return
        raise AssertionError(f"no pending read at {offset}")


class ReadaheadGate(GateServer):
    """Release the foreground fill and hold later tagged read-ahead replies."""

    def _send_response(self, conn, kind, tag, payload, response):
        if kind == Tread and struct.unpack_from("<Q", payload, 4)[0] == 0:
            conn.sendall(response)
            return
        super()._send_response(conn, kind, tag, payload, response)


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))

    def start(self, target, *options, cache=True, readahead="0"):
        args = ["--root", str(self.root)] if cache else []
        if readahead is not None:
            args.extend(["--readahead", readahead])
        args.extend([*options, f"127.0.0.1:{target.port}"])
        return self.stack.enter_context(ProxyProcess(args))

    def client(self, proxy, tree="", user="u", msize=8192):
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", proxy.port)))
        client.version(msize)
        client.attach(1, user, tree)
        return client

    def file(self, client, fid=2, names=("file",), mode=0):
        client.walk(1, fid, names)
        client.open(fid, mode)

    def command(self, proxy, command, expected):
        proxy.proc.stdin.write(command + "\n")
        proxy.proc.stdin.flush()
        for line in proxy.proc.stderr:
            if line.rstrip() == expected:
                return
        self.fail(f"missing acknowledgement for {command}")

    def submit(self, client, tag, offset, count=1, fid=2):
        send_frame(client.sock, Tread, tag, u32(fid) + u64(offset) + u32(count))

    def read_reply(self, client):
        kind, tag, payload = recv_frame(client.sock)
        self.assertEqual(kind, Rread)
        return tag, parse_rread(payload)

    def wait_ranges(self, *expected, timeout=3):
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            def ranges():
                return db.execute("SELECT start,end FROM ranges ORDER BY start").fetchall()
            self.assertTrue(wait_for(lambda: ranges() == list(expected), timeout),
                            f"expected {expected}, got {ranges()}")

    def slow_cache(self):
        gate = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = gate / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim)], check=True)
        return gate, shim

    def test_preview_stays_partial_until_every_range_is_verified(self):
        contents = b"0123456789abcdef"
        target = self.stack.enter_context(FileServer({"file": contents}, latency_ms=0))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 0, 4), contents[:4])
        self.assertEqual(client.read(2, 12, 4), contents[12:])
        proxy.wait_cache_writes()
        self.assertFalse((self.root / "file").exists())
        self.assertEqual(len(list(self.root.glob(".p9-proxy-partials/*.part"))), 1)
        proxy.proc.stdin.write("stats file\n")
        proxy.proc.stdin.flush()
        self.assertIn("partial  8 / 16 verified bytes", proxy.proc.stdout.readline())
        self.assertEqual(client.read(2, 1, 2), contents[1:3])
        self.assertEqual(client.read(2, 2, 6), contents[2:4])
        self.assertEqual(target.read_count("file"), 2)
        self.assertEqual(client.read(2, 4, 8), contents[4:12])
        proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), contents)
        self.assertFalse(list(self.root.glob(".p9-proxy-partials/*.part")))
        self.assertEqual(client.read(2, 3, 10), contents[3:13])
        self.assertEqual(target.read_count("file"), 3)

    def test_partial_ctime_drift_between_fills_preserves_verified_ranges(self):
        data = bytes(range(251)) * 100
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        for offset in range(0, len(data), 8000):
            self.assertEqual(client.read(2, offset, 8000), data[offset:offset + 8000])
            proxy.wait_cache_writes()
            if offset + 8000 < len(data):
                part = next(self.root.glob(".p9-proxy-partials/*.part"))
                # Model NFS reporting a later ctime after the proxy closed the
                # writer. Keep inode, size, mtime and contents unchanged.
                before = part.stat()
                time.sleep(0.01)
                part.chmod(0o600)
                self.assertNotEqual(part.stat().st_ctime_ns, before.st_ctime_ns)
                proxy.proc.stdin.write("stats file\n")
                proxy.proc.stdin.flush()
                self.assertIn(f"partial  {offset + 8000} / {len(data)} verified bytes  ranges=1 first=0",
                              proxy.proc.stdout.readline())
                self.assertEqual(client.read(2, offset, 4), data[offset:offset + 4])
        self.wait_ranges((0, len(data)), timeout=0.2)
        stats = proxy.stats()
        self.assertEqual(stats["partial_ctime_changes"], "3")
        self.assertEqual(stats["partial_resets"], "0")
        self.assertEqual((self.root / "file").read_bytes(), data)
        client.rpc(Tclunk, u32(2))
        self.file(client)
        self.assertEqual(client.read(2, 0, 8000), data[:8000])
        self.assertEqual(target.read_count("file"), 4)

    def test_partial_content_change_discards_old_ranges(self):
        data = b"abcdefgh"
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 0, 4), b"abcd")
        proxy.wait_cache_writes()
        part = next(self.root.glob(".p9-proxy-partials/*.part"))
        part.write_bytes(b"!!!!!!!!")
        self.assertEqual(client.read(2, 4, 4), b"efgh")
        self.wait_ranges((4, 8))
        self.assertEqual(proxy.stats()["partial_resets"], "1")
        self.assertFalse((self.root / "file").exists())
        self.assertEqual(client.read(2, 0, 4), b"abcd")
        proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), data)

    def test_restart_requires_original_ctime_for_inherited_part(self):
        target = self.stack.enter_context(FileServer({"file": b"abcdefgh"}, latency_ms=0))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 0, 4), b"abcd")
        proxy.wait_cache_writes()
        client.close()
        proxy.proc.terminate()
        proxy.proc.wait(3)
        part = next(self.root.glob(".p9-proxy-partials/*.part"))
        before = part.stat()
        time.sleep(0.01)
        part.write_bytes(b"!!!!!!!!")
        os.utime(part, ns=(before.st_atime_ns, before.st_mtime_ns))
        client = self.client(self.start(target))
        self.file(client)
        self.assertEqual(client.read(2, 0, 4), b"abcd")
        self.assertEqual(target.read_count("file"), 2)

    def test_complete_local_file_is_preserved_during_preview_and_publication(self):
        target = self.stack.enter_context(FileServer({"file": b"new!"}, latency_ms=0))
        public = self.root / "file"
        public.write_bytes(b"existing local file")
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 2, 2), b"w!")
        self.assertEqual(public.read_bytes(), b"existing local file")
        self.assertEqual(client.read(2, 0, 2), b"ne")
        proxy.wait_cache_writes()
        self.assertEqual(client.read(2, 0, 4), b"new!")
        self.assertEqual(proxy.stats()["local_file_opens"], "1")
        self.assertEqual(public.read_bytes(), b"existing local file")
        self.assertEqual(target.read_count("file"), 2)

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_publication_records_final_identity_and_checks_substituted_bytes(self):
        shim = Path(self.stack.enter_context(tempfile.TemporaryDirectory())) / "move_identity.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("move_identity.c")),
                        "-o", str(shim)], check=True)
        data = b"published contents"
        target = self.stack.enter_context(FileServer({"file": data, "substituted": data}, latency_ms=0))
        with patch.dict(os.environ, LD_PRELOAD=str(shim)):
            proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        self.assertEqual(reader.read(2, 0, len(data)), data)
        proxy.wait_cache_writes()
        st = (self.root / "file").stat()
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("SELECT staged,dev,ino,ctime,ns FROM files WHERE path='file'").fetchone(),
                             (0, st.st_dev, st.st_ino, *divmod(st.st_ctime_ns, 10**9)))
        self.assertEqual(reader.read(2, 4, 5), data[4:9])
        self.assertEqual(target.read_count("file"), 1)
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("SELECT check_blocks FROM files WHERE path='file'").fetchone(), (0,))
        self.file(reader, 3, ["substituted"])
        self.assertEqual(reader.read(3, 0, len(data)), data)
        proxy.wait_cache_writes()
        self.assertEqual((self.root / "substituted").read_bytes(), b"!" + data[1:])
        self.assertEqual(reader.read(3, 0, 4), data[:4])
        self.assertEqual(target.read_count("substituted"), 2)

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_changed_inode_checks_only_requested_blocks_across_restart(self):
        work = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim, reads = work / "move_identity.so", work / "reads"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("move_identity.c")),
                        "-o", str(shim)], check=True)
        mib = 1 << 20
        data = b"a" * mib + b"b" * mib + b"tail"
        target = self.stack.enter_context(FileServer({"substituted": data}, latency_ms=0, max_msize=4*mib))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_MOVE_READS=str(reads)):
            proxy = self.start(target)
        reader = self.client(proxy, msize=4*mib)
        self.file(reader, names=["substituted"])
        self.assertEqual(reader.read(2, 0, len(data)), data)
        proxy.wait_cache_writes()
        self.assertFalse(reads.exists(), "publication scanned a mirror")
        reader.close()
        proxy.proc.terminate()
        proxy.proc.wait(5)
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            blocks = db.execute("SELECT start,end,sha256 FROM block_hashes ORDER BY start").fetchall()
            self.assertEqual(blocks, [(i, min(i+mib, len(data)), hashlib.sha256(data[i:i+mib]).digest())
                                      for i in range(0, len(data), mib)])
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_MOVE_READS=str(reads)):
            proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader, names=["substituted"])
        self.assertFalse(reads.exists(), "restart scanned a mirror")
        self.assertEqual(reader.read(2, mib+99, 32), b"b" * 32)
        self.assertEqual(reader.read(2, mib+131, 32), b"b" * 32)
        self.assertEqual(reads.read_text().splitlines(), [f"{mib} {mib}"])
        self.assertEqual(proxy.stats()["block_checks"], "1")
        self.assertEqual(reader.read(2, 2*mib-2, 6), b"bbtail")
        self.assertEqual(target.read_count("substituted"), 1)
        # The move shim damaged byte zero. Even a read deeper in that block
        # must fall back to the origin, while a good block stays usable.
        self.assertEqual(reader.read(2, 128, 32), b"a" * 32)
        self.assertEqual(target.read_count("substituted"), 2)
        self.assertEqual(proxy.stats()["block_check_failures"], "1")
        self.assertEqual(reader.read(2, 2*mib, 4), b"tail")
        self.assertEqual(target.read_count("substituted"), 2)
        self.command(proxy, "invalidate substituted", "invalidated substituted")
        self.assertTrue((self.root / "substituted").is_file())
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM block_hashes").fetchone(), (0,))

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_missing_block_digest_does_not_authorize_new_inode(self):
        target = self.stack.enter_context(FileServer({"file": b"abcdefgh"}, latency_ms=0))
        proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        self.assertEqual(reader.read(2, 0, 4), b"abcd")
        proxy.wait_cache_writes()
        reader.close()
        proxy.proc.terminate()
        proxy.proc.wait(5)
        # An older release cached the prefix without writing any digests.
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            db.execute("DROP TABLE block_hashes")
            db.execute("ALTER TABLE files DROP COLUMN check_blocks")
            db.commit()
        shim = Path(self.stack.enter_context(tempfile.TemporaryDirectory())) / "move_identity.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("move_identity.c")),
                        "-o", str(shim)], check=True)
        with patch.dict(os.environ, LD_PRELOAD=str(shim)):
            proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        self.assertEqual(reader.read(2, 4, 4), b"efgh")
        proxy.wait_cache_writes()
        self.assertEqual(reader.read(2, 4, 4), b"efgh")
        self.assertEqual(target.read_count("file"), 2)
        self.assertEqual(reader.read(2, 0, 1), b"a")
        self.assertEqual(target.read_count("file"), 3)
        self.assertEqual(proxy.stats()["block_check_failures"], "1")

    def test_overlapping_fills_only_hash_and_write_uncovered_bytes(self):
        data = b"abcdefghijkl"
        target = self.stack.enter_context(GateServer({"file": data}, latency_ms=0))
        proxy = self.start(target)
        first, second = self.client(proxy), self.client(proxy)
        self.file(first)
        self.file(second)
        self.submit(first, 100, 0, 8)
        target.held(1)
        self.submit(second, 101, 2, 4)
        target.held(2)
        target.release(2)
        self.assertEqual(self.read_reply(second), (101, data[2:6]))
        target.release(0)
        self.assertEqual(self.read_reply(first), (100, data[:8]))
        proxy.wait_cache_writes()
        self.assertEqual(proxy.stats()["cached_bytes_written"], "8")
        self.wait_ranges((0, 8))
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("SELECT start,end,sha256 FROM block_hashes ORDER BY start").fetchall(),
                             [(a, b, hashlib.sha256(data[a:b]).digest()) for a, b in [(0, 2), (2, 6), (6, 8)]])
        self.assertEqual(second.read(2, 0, 8), data[:8])
        self.assertEqual(target.read_count("file"), 2)

    def test_rebind_old_complete_file_checks_source_digest_without_network_reads(self):
        name = "Tomorrow's Enterprise.mkv"
        data = b"verified contents"
        target = self.stack.enter_context(FileServer({name: data}, latency_ms=0))
        proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader, names=[name])
        self.assertEqual(reader.read(2, 0, len(data)), data)
        proxy.wait_cache_writes()
        moved = self.root / "copy"
        moved.write_bytes(data)
        os.replace(moved, self.root / name)
        proxy.proc.stdin.write(f"stat {name}\n")
        proxy.proc.stdin.flush()
        self.assertIn("local identity changed", proxy.proc.stdout.readline())
        self.command(proxy, f"rebind 1 {'0' * 64} {name}",
                     "rebind failed: published file does not match the source checksum and size")
        self.command(proxy, f"rebind 1 {hashlib.sha256(data).hexdigest()} {name}", f"rebound {name}")
        proxy.proc.stdin.write(f"stats {name}\n")
        proxy.proc.stdin.flush()
        self.assertIn("complete ", proxy.proc.stdout.readline())
        self.assertEqual(reader.read(2, 2, 5), data[2:7])
        self.assertEqual(target.read_count(name), 1)

    def test_legacy_indexed_partial_moves_without_refetching(self):
        target = self.stack.enter_context(FileServer({"file": b"abcdef"}, latency_ms=0))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 4, 2), b"ef")
        proxy.wait_cache_writes()
        client.close()
        proxy.proc.terminate()
        proxy.proc.wait(5)
        public = self.root / "file"
        next(self.root.glob(".p9-proxy-partials/*.part")).rename(public)
        st = public.stat()
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            db.execute("UPDATE files SET ctime=?, ns=?", divmod(st.st_ctime_ns, 10**9))
            db.execute("ALTER TABLE files DROP COLUMN staged")
            db.commit()
        proxy = self.start(target)
        client = self.client(proxy)
        self.assertFalse(public.exists())
        self.file(client)
        self.assertEqual(client.read(2, 4, 2), b"ef")
        self.assertEqual(target.read_count("file"), 1)
        self.assertEqual(client.read(2, 0, 4), b"abcd")
        proxy.wait_cache_writes()
        self.assertEqual(public.read_bytes(), b"abcdef")

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_queued_first_reads_share_the_local_window_after_restart_and_reconnect(self):
        gate = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = gate / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim)], check=True)
        unit = 32768
        data = b"".join(bytes([i]) * unit for i in range(16))
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        seed = self.start(target)
        writer = self.client(seed, msize=1048576)
        self.file(writer)
        self.assertEqual(writer.read(2, 0, len(data)), data)
        seed.wait_cache_writes()
        writer.close()
        seed.proc.terminate()
        seed.proc.wait(5)
        self.assertEqual((self.root / "file").read_bytes(), data)
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.start(target, readahead="1mb")
        for session in ("restart", "reconnect"):
            with self.subTest(session=session):
                reader = self.client(proxy, msize=131072)
                self.file(reader)
                before = proxy.stats()
                (gate / "held").unlink(missing_ok=True)
                (gate / "read").touch()
                try:
                    # Hold the first mirror open until all later reads have queued.
                    self.submit(reader, 100, 0, unit)
                    self.assertTrue(wait_for((gate / "held").exists))
                    for i in range(1, 16):
                        self.submit(reader, 100 + i, i * unit, unit)
                    self.assertEqual(reader.rpc(Tflush, u16(5000))[0], Rflush)
                finally:
                    (gate / "read").unlink()
                replies = dict(self.read_reply(reader) for _ in range(16))
                self.assertEqual(b"".join(replies[100 + i] for i in range(16)), data)
                reader.close()
                after = proxy.stats()
                self.assertEqual(after["bytes_read_from_server"], "0")
                self.assertEqual(target.read_count("file"), 1)
                self.assertEqual(int(after["local_file_opens"]) - int(before["local_file_opens"]), 1)
                self.assertEqual(int(after["local_pread_bytes"]) - int(before["local_pread_bytes"]), len(data))
                self.assertGreaterEqual(int(after["local_buffer_hits"]) - int(before["local_buffer_hits"]), 12)

    def test_completed_cache_grows_sequential_windows_past_one_mib(self):
        self.check_sequential_windows(partial=False)

    def test_partial_cache_grows_sequential_windows_past_one_mib(self):
        self.check_sequential_windows(partial=True)

    def check_sequential_windows(self, partial):
        mib = 1024 * 1024
        step = mib // 2
        size = (32 if partial else 12) * mib
        cached = 24 * mib if partial else size
        data = (bytes(range(251)) * (size // 251 + 1))[:size]
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0, max_msize=mib))
        proxy = self.start(target)
        seed = self.client(proxy, msize=mib)
        self.file(seed)
        for offset in range(0, cached, step):
            self.assertEqual(seed.read(2, offset, step), data[offset:offset + step])
        proxy.wait_cache_writes()
        seed.close()
        self.assertEqual((self.root / "file").is_file(), not partial)

        cap = 8 if partial else 64
        self.command(proxy, f"set readahead {cap}mb", f"readahead set to {cap * mib}")
        reader = self.client(proxy, msize=mib)
        self.file(reader)
        before = proxy.stats()
        for offset in range(0, 12 * mib, step):
            self.assertEqual(reader.read(2, offset, step), data[offset:offset + step])
        after = proxy.stats()
        self.assertEqual(after["bytes_read_from_server"], before["bytes_read_from_server"])
        self.assertLessEqual(int(after["local_pread_calls"]) - int(before["local_pread_calls"]), 4)
        local_bytes = int(after["local_pread_bytes"]) - int(before["local_pread_bytes"])
        self.assertGreaterEqual(local_bytes, 12 * mib)
        self.assertLessEqual(local_bytes, cached)
        opens = "local_partial_opens" if partial else "local_file_opens"
        self.assertEqual(int(after[opens]) - int(before[opens]), 1)

    def test_two_readers_keep_separate_local_windows_for_one_cached_file(self):
        unit = 8168
        data = (bytes(range(251)) * 13056)[:3 * 1024 * 1024]
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0, max_msize=1024 * 1024))
        proxy = self.start(target)
        seed = self.client(proxy, msize=1024 * 1024)
        self.file(seed)
        for offset in range(0, len(data), 512 * 1024):
            self.assertEqual(seed.read(2, offset, 512 * 1024), data[offset:offset+512*1024])
        seed.close()
        self.command(proxy, "set readahead 1mb", "readahead set to 1048576")
        reader = self.client(proxy)
        self.file(reader)
        self.file(reader, fid=3)
        before = proxy.stats()
        for i in range(64):
            for fid, offset in ((2, i * unit), (3, 1024 * 1024 + i * unit)):
                self.assertEqual(reader.read(fid, offset, unit), data[offset:offset+unit])
        after = proxy.stats()
        self.assertEqual(after["bytes_read_from_server"], before["bytes_read_from_server"])
        self.assertGreaterEqual(int(after["local_buffer_hits"]) - int(before["local_buffer_hits"]), 100)
        self.assertLess(int(after["local_pread_bytes"]) - int(before["local_pread_bytes"]), 4 * 1024 * 1024)

    def test_two_streams_keep_independent_pending_readahead_for_one_file(self):
        unit = 8192 - 11
        data = (bytes(range(251)) * 2300)[:64 * unit]
        target = self.stack.enter_context(GateServer({"file": data}, latency_ms=0, max_msize=8192))
        target.hold = None
        proxy = self.start(target, "--data-connections", "2", "--pipeline-depth", "2")
        client = self.client(proxy)
        self.file(client)
        self.file(client, fid=3)
        for fid, start in ((2, 0), (3, 32 * unit)):
            for offset in range(start, start + 4 * unit, unit):
                self.assertEqual(client.read(fid, offset, unit), data[offset:offset+unit])
        self.command(proxy, f"set readahead {2 * unit}", f"readahead set to {2 * unit}")
        target.hold = Tread
        self.submit(client, 100, 4 * unit, unit)
        target.held(1)
        target.release(4 * unit)
        self.assertEqual(self.read_reply(client), (100, data[4*unit:5*unit]))
        target.held(2)
        self.submit(client, 101, 36 * unit, unit, fid=3)
        target.held(3)
        target.release(36 * unit)
        self.assertEqual(self.read_reply(client), (101, data[36*unit:37*unit]))
        # At depth two each socket can have one unanswered speculative
        # read. Complete the first stream's requests and keep both fids.
        target.release(5 * unit)
        self.assertEqual(client.read(2, 5 * unit, unit), data[5*unit:6*unit])
        with target.seen:
            self.assertTrue(any(offset == 6 * unit for offset, _ in target.pending.values()))
        target.hold = None
        for socket_tag, (offset, _) in list(target.pending.items()):
            target.release(offset)

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_verified_readahead_replies_while_its_own_disk_sync_is_held(self):
        gate, shim = self.slow_cache()
        unit = 501
        data = (bytes(range(251)) * 6)[:3 * unit]
        target = self.stack.enter_context(ReadaheadGate({"file": data}, latency_ms=0, max_msize=512))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.start(target, readahead="8kb")
        reader = self.client(proxy)
        self.file(reader)
        self.assertEqual(reader.read(2, 0, unit), data[:unit])
        target.held(2)
        self.wait_ranges((0, unit))
        (gate / "sync").touch()
        try:
            self.submit(reader, 100, unit, unit)
            self.assertTrue(wait_for(lambda: proxy.stats()["readahead_waits"] == "1"))
            target.hold = None
            target.release(unit)
            target.release(2 * unit)
            self.assertTrue(wait_for((gate / "held").exists))
            reader.sock.settimeout(1)
            self.assertEqual(self.read_reply(reader), (100, data[unit:2 * unit]))
            self.assertEqual(reader.read(2, 2 * unit, unit), data[2 * unit:])
            self.wait_ranges((0, unit))
            self.assertFalse((self.root / "file").exists())
        finally:
            (gate / "sync").unlink()
        self.assertTrue(wait_for((self.root / "file").is_file))
        self.assertEqual((self.root / "file").read_bytes(), data)

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_demand_fills_and_invalidation_continue_with_disk_sync_held(self):
        gate, shim = self.slow_cache()
        data = b"a verified demand fill"
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        (gate / "sync").touch()
        try:
            reader.sock.settimeout(1)
            self.assertEqual(reader.read(2, 0, 4), data[:4])
            self.assertTrue(wait_for((gate / "held").exists))
            self.wait_ranges()
            self.assertEqual(proxy.stats()["cached_bytes_written"], "0")
            self.assertEqual(reader.read(2, 0, 4), data[:4])
            self.assertEqual(target.read_count("file"), 1)
            self.assertEqual(reader.read(2, 4, len(data) - 4), data[4:])
            self.assertEqual(proxy.stats()["cache_write_queue_bytes"], str(len(data)))
            self.command(proxy, "invalidate file", "invalidated file")
        finally:
            (gate / "sync").unlink()
        self.assertTrue(wait_for(lambda: proxy.stats()["cache_write_queue_bytes"] == "0"))
        self.wait_ranges()
        self.assertFalse((self.root / "file").exists())

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_disk_hit_on_a_different_range_can_overtake_its_blocked_file_writer(self):
        gate, shim = self.slow_cache()
        data = bytes(range(128))
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.start(target)
        writer, reader = self.client(proxy), self.client(proxy)
        self.file(writer)
        self.file(reader)
        self.assertEqual(writer.read(2, 0, 32), data[:32])
        proxy.wait_cache_writes()
        (gate / "sync").touch()
        try:
            self.assertEqual(writer.read(2, 32, 32), data[32:64])
            self.assertTrue(wait_for((gate / "held").exists))
            reader.sock.settimeout(1)
            self.assertEqual(reader.read(2, 0, 32), data[:32])
            self.assertEqual(target.read_count("file"), 3)
            self.assertEqual(proxy.stats()["cache_write_queue_bytes"], "32")
            self.wait_ranges((0, 32))
        finally:
            (gate / "sync").unlink()
        self.wait_ranges((0, 64))
        proxy.wait_cache_writes()
        self.assertEqual(reader.read(2, 0, 64), data[:64])
        self.assertEqual(target.read_count("file"), 3)

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_pinned_partial_seeks_across_a_hole_during_another_fill(self):
        gate, shim = self.slow_cache()
        data = bytes(range(128))
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.start(target)
        writer, reader = self.client(proxy), self.client(proxy)
        self.file(writer)
        self.file(reader)
        for pos in (0, 96):
            self.assertEqual(writer.read(2, pos, 32), data[pos:pos+32])
        proxy.wait_cache_writes()
        self.assertEqual(reader.read(2, 0, 32), data[:32])
        before = proxy.stats()
        (gate / "sync").touch()
        try:
            self.assertEqual(writer.read(2, 32, 32), data[32:64])
            self.assertTrue(wait_for((gate / "held").exists))
            reader.sock.settimeout(1)
            self.assertEqual(reader.read(2, 96, 32), data[96:])
            self.assertEqual(reader.read(2, 0, 32), data[:32])
            self.assertEqual(target.read_count("file"), 3)
            self.assertEqual(proxy.stats()["local_partial_opens"], before["local_partial_opens"])
        finally:
            (gate / "sync").unlink()

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_adjacent_writes_merge_while_first_partial_is_being_staged(self):
        gate, shim = self.slow_cache()
        data = b"abcdefghijkl"
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        (gate / "write").touch()
        try:
            reader.sock.settimeout(1)
            self.assertEqual(reader.read(2, 0, 4), data[:4])
            self.assertTrue(wait_for((gate / "held").exists))
            self.assertEqual(reader.read(2, 4, 4), data[4:8])
            self.assertEqual(reader.read(2, 8, 4), data[8:])
            self.assertEqual(proxy.stats()["cache_write_queue_bytes"], str(len(data)))
        finally:
            (gate / "write").unlink()
        proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), data)
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("SELECT start,end FROM block_hashes ORDER BY start").fetchall(), [(0, 4), (4, 12)])

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_cached_partial_reads_continue_while_readahead_sync_is_held(self):
        gate = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = gate / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim)], check=True)
        mib = 1 << 20
        data = b"".join(bytes([i]) * mib for i in range(9))
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0, max_msize=2*mib))
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            proxy = self.start(target)
        seed = self.client(proxy, msize=2*mib)
        self.file(seed)
        for pos in range(0, 6*mib, mib):
            self.assertEqual(seed.read(2, pos, mib), data[pos:pos+mib])
        seed.close()
        reader = self.client(proxy, msize=2*mib)
        self.file(reader)
        before = proxy.stats()
        for pos in range(0, 3*mib, mib):
            self.assertEqual(reader.read(2, pos, mib), data[pos:pos+mib])
        self.command(proxy, "set readahead 6mb", f"readahead set to {6*mib}")
        (gate / "sync").touch()
        try:
            self.assertEqual(reader.read(2, 3*mib, 8192), data[3*mib:3*mib+8192])
            self.assertTrue(wait_for((gate / "held").exists))
            reader.sock.settimeout(2)
            for pos in range(3*mib+8192, 6*mib, 8192):
                self.assertEqual(reader.read(2, pos, 8192), data[pos:pos+8192])
            after = proxy.stats()
            self.assertEqual(int(after["bytes_read_from_server"]) - int(before["bytes_read_from_server"]), 3*mib)
            self.assertEqual(int(after["readahead_bytes"]), 3*mib)
            self.assertEqual(int(after["cached_bytes_read"]) - int(before["cached_bytes_read"]), 6*mib)
            self.assertEqual(after["cached_bytes_written"], before["cached_bytes_written"])
            self.assertEqual(after["cache_misses"], before["cache_misses"])
            self.assertEqual(after["local_partial_opens"], "1")
        finally:
            (gate / "sync").unlink()
        self.assertTrue(wait_for((self.root / "file").is_file))
        self.assertEqual(reader.read(2, 6*mib, 8192), data[6*mib:6*mib+8192])
        self.assertEqual((self.root / "file").read_bytes(), data)

    def test_expired_partial_avoids_per_block_metadata_queries_during_probe(self):
        data = bytes(range(256)) * 4096
        target = self.stack.enter_context(GateServer({"file": data}, latency_ms=0))
        target.hold = None
        proxy = self.start(target, "--stat-expiry", "1s")
        seed = self.client(proxy, msize=1048576)
        self.file(seed)
        self.assertEqual(seed.read(2, 0, 512 * 1024), data[:512 * 1024])
        seed.close()
        self.command(proxy, "set readahead 65536", "readahead set to 65536")
        time.sleep(1.05)
        reader = self.client(proxy, msize=131072)
        self.file(reader)
        target.hold = Tstat
        before = proxy.stats()
        try:
            for offset in range(0, 256 * 1024, 4096):
                self.assertEqual(reader.read(2, offset, 4096), data[offset:offset + 4096])
            target.held(1)
            after = proxy.stats()
            self.assertEqual(target.read_count("file"), 1)
            self.assertEqual(int(after["cache_hits"]) - int(before["cache_hits"]), 64)
            self.assertEqual(after["bytes_read_from_server"], before["bytes_read_from_server"])
            self.assertLessEqual(int(after["stat_cache_expired"]) - int(before["stat_cache_expired"]), 3)
            self.assertLessEqual(int(after["sqlite_metadata_hits"]) - int(before["sqlite_metadata_hits"]), 3)
        finally:
            target.hold = None
            target.release(None)

    def test_partial_window_is_revoked_by_writes(self):
        data = bytes(range(256)) * 256
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        self.assertEqual(reader.read(2, 0, 8000), data[:8000])
        proxy.wait_cache_writes()
        self.command(proxy, "set readahead 256", "readahead set to 256")
        # Grow the local buffer without pinning a shared descriptor on the partial.
        for offset in (0, 64, 128):
            self.assertEqual(reader.read(2, offset, 64), data[offset:offset + 64])
        stats = proxy.stats()
        self.assertGreater(int(stats["local_buffer_hits"]), 0)
        self.assertEqual(stats["local_file_opens"], "0")
        self.assertEqual(target.read_count("file"), 1)

        writer = self.client(proxy)
        self.file(writer, mode=1)
        self.assertEqual(writer.rpc(Twrite, u32(2) + u64(192) + u32(4) + b"new!")[0], Rwrite)
        self.assertEqual(reader.read(2, 192, 4), b"new!")

    def test_partial_window_stops_at_first_hole(self):
        data = bytes(range(256)) * 4
        target = self.stack.enter_context(ReadaheadGate({"file": data}, latency_ms=0))
        proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        self.assertEqual(reader.read(2, 0, 220), data[:220])
        proxy.wait_cache_writes()
        self.command(proxy, "set readahead 256", "readahead set to 256")
        self.assertEqual(reader.read(2, 0, 64), data[:64])
        self.assertEqual(reader.read(2, 64, 64), data[64:128])
        target.held(1)
        try:
            self.assertEqual(reader.read(2, 128, 128), data[128:220])
        finally:
            target.release(220)

    def test_completed_reads_pin_once_per_fid_and_revoke_buffered_aliases(self):
        data = bytes(range(256)) * 256
        node = MockNode(data, path_id=25)
        target = self.stack.enter_context(FileServer({"file": node, "alias": node}, latency_ms=0))
        proxy = self.start(target, readahead="1mb")
        first = self.client(proxy)
        self.file(first)
        for offset in range(0, len(data), 4096):
            self.assertEqual(first.read(2, offset, 4096), data[offset:offset + 4096])
        first.rpc(Tclunk, u32(2))
        proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), data)
        before = proxy.stats()
        second = self.client(proxy)
        for reader in (first, second):
            self.file(reader)
            for offset in range(0, 3072, 512):
                self.assertEqual(reader.read(2, offset, 512), data[offset:offset + 512])
        stats = proxy.stats()
        self.assertEqual(int(stats["local_file_opens"]) - int(before["local_file_opens"]), 2)
        self.assertGreater(int(stats["local_buffer_hits"]), int(before["local_buffer_hits"]))
        self.assertEqual(int(stats["cached_bytes_read"]) - int(before["cached_bytes_read"]), 6144)

        self.command(proxy, "invalidate unrelated", "invalidated unrelated")
        self.assertEqual(first.read(2, 8192, 512), data[8192:8704])
        self.assertEqual(proxy.stats()["local_file_opens"], stats["local_file_opens"])
        writer = self.client(proxy)
        self.file(writer, names=["alias"], mode=1)
        offset, patch = 3072, b"changed"
        self.assertEqual(writer.rpc(Twrite, u32(2) + u64(offset) + u32(len(patch)) + patch)[0], Rwrite)
        for reader in (second, first):
            self.assertEqual(reader.read(2, offset, len(patch)), patch)
            reader.rpc(Tclunk, u32(2))

    def test_local_seek_overtakes_slow_fill_on_same_file(self):
        target = self.stack.enter_context(GateServer({"file": b"0123456789"}, latency_ms=0))
        target.hold = None
        client = self.client(self.start(target, "--pipeline-depth", "1"))
        self.file(client)
        self.assertEqual(client.read(2, 0, 4), b"0123")
        target.hold = Tread
        self.submit(client, 100, 8, 2)
        target.held(1)
        self.submit(client, 101, 1, 2)
        try:
            self.assertEqual(self.read_reply(client), (101, b"12"))
            self.assertEqual(target.read_count("file"), 2)
        finally:
            target.hold = None
            target.release(8)
        self.assertEqual(self.read_reply(client), (100, b"89"))

    def test_bounded_file_readahead_pipelines_small_frames_and_leaves_seeks_local(self):
        data = bytes(range(251)) * 600
        target = self.stack.enter_context(ReadaheadGate({"file": data}, latency_ms=0, max_msize=8192))
        target.hold = None
        proxy = self.start(target, readahead="64kb")
        client = self.client(proxy)
        self.file(client)
        unit = 8192 - 11
        self.assertEqual(client.read(2, 0, unit), data[:unit])
        self.wait_ranges((0, 3 * unit))
        target.hold = Tread
        self.assertEqual(client.read(2, unit, unit), data[unit:2 * unit])
        target.held(3)  # depth four leaves one foreground slot
        self.assertFalse((self.root / "file").exists())
        self.assertEqual(client.read(2, 2 * unit, 7), data[2 * unit:2 * unit + 7])
        with target.seen:
            offsets = [o for o, _ in target.pending.values()]
        target.hold = None
        for offset in reversed(offsets):
            target.release(offset)
        self.wait_ranges((0, 3 * (2 * unit + 7)))
        reads = target.read_count("file")
        self.assertEqual(client.read(2, 40000, 31), data[40000:40031])
        self.assertEqual(target.read_count("file"), reads)
        self.assertFalse((self.root / "file").exists())

    def test_bulk_fill_uses_its_own_iounit_and_preserves_the_client_limit(self):
        class Units(FileServer):
            def _handle(self, kind, tag, payload, fids):
                unit = 4096 if fids.get("msize", 0) <= 128 * 1024 else 10240
                if kind == Tread:
                    _, offset, count = struct.unpack("<IQI", payload)
                    self.reads.append((offset, count))
                    if count > unit:
                        return frame(Rerror, tag, s9("over iounit"))
                reply = super()._handle(kind, tag, payload, fids)
                return reply[:-4] + u32(unit) if kind == Topen else reply

        data = bytes(range(251)) * 128
        target = self.stack.enter_context(Units({"file": data}, latency_ms=0))
        target.reads = []
        client = self.client(self.start(target, readahead=None))
        self.file(client)
        self.assertEqual(client.read(2, 0, 8000), data[:4096])
        self.assertEqual(target.reads[0], (0, 10240))
        self.wait_ranges((0, 3 * 4096))

    def test_demand_joins_tagged_readahead_and_can_flush_before_validation(self):
        class Offsets(ReadaheadGate):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tread:
                    self.offsets.append(struct.unpack_from("<Q", payload, 4)[0])
                return super()._handle(kind, tag, payload, fids)

        data = bytes(range(251)) * 40
        target = self.stack.enter_context(Offsets({"file": data}, latency_ms=0, max_msize=512))
        target.offsets = []
        proxy = self.start(target, readahead="8kb")
        client = self.client(proxy)
        self.file(client)
        unit = 501
        self.assertEqual(client.read(2, 0, unit), data[:unit])
        target.held(2)
        target.hold = Tstat
        target.release(2 * unit)
        target.release(unit)
        target.held(1)  # The origin has supplied the bytes but validation is still pending.
        client.walk(1, 9, [])
        self.submit(client, 100, unit, unit)
        self.submit(client, 101, 2 * unit, unit)
        self.assertTrue(wait_for(lambda: int(proxy.stats()["readahead_waits"]) == 2))
        self.assertEqual(client.rpc(Tflush, u16(101))[0], Rflush)
        client.rpc(Tclunk, u32(9), tag=101)
        target.hold = None
        target.release(None)
        self.assertEqual(self.read_reply(client), (100, data[unit:2 * unit]))
        self.assertEqual(target.offsets.count(unit), 1)
        self.assertEqual(target.offsets.count(2 * unit), 1)

    def listed_file(self, link_type, data, msize=8192):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (export / "file").write_bytes(data)
        origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        link = self.stack.enter_context(link_type(origin.port, latency_ms=5))
        proxy = self.start(link, readahead=None)
        client = self.client(proxy, msize=msize)
        client.walk(1, 3, [])
        client.open(3)
        row, = client.readdir(3, 8168, fill_buffer=True)
        client.rpc(Tclunk, u32(3))
        client.walk(1, 4, ["file"])
        self.assertEqual(client.stat(4), row)
        return proxy, link, client, row

    def test_late_reader_can_use_checked_prefix_while_next_block_is_held(self):
        mib = 1 << 20
        unit = mib + 24 - 11
        checking, checked, issued, held, release = (threading.Event() for _ in range(5))

        class Checkpoints(StandaloneLink):
            first = None

            def _handle(self, kind, tag, payload, fids):
                if kind == Tread and payload[4:12] == u64(2 * unit):
                    issued.set()
                return super()._handle(kind, tag, payload, fids)

            def _send_response(self, conn, kind, tag, payload, response):
                if kind == Tread and payload[4:12] == u64(unit):
                    self.first = conn
                if kind == Tstat and conn is self.first:
                    checking.set()
                    checked.wait(5)
                if kind == Tread and payload[4:12] == u64(2 * unit):
                    held.set()
                    release.wait(5)
                super()._send_response(conn, kind, tag, payload, response)

        data = (bytes(range(251)) * (3 * mib // 251 + 1))[:3 * mib]
        proxy, _, client, _ = self.listed_file(Checkpoints, data, msize=mib + 24)
        client.walk(4, 2, [])
        client.open(2)
        try:
            self.assertEqual(client.read(2, 0, mib), data[:mib])
            self.assertEqual(client.read(2, mib, unit - mib), data[mib:unit])
            self.assertTrue(checking.wait(2))
            self.assertTrue(issued.wait(2))  # No extra round trip for the check.
            self.submit(client, 100, unit, 8168)
            self.assertTrue(wait_for(lambda: int(proxy.stats()["readahead_waits"]) == 1))
            self.wait_ranges((0, unit))
            self.assertEqual(client.rpc(Tflush, u16(100))[0], Rflush)
            checked.set()
            self.assertTrue(held.wait(2))
            self.wait_ranges((0, unit))  # No remaining demand, keep batching.
            client.sock.settimeout(2)
            self.assertEqual(client.read(2, unit, 8168), data[unit:unit+8168])
            self.wait_ranges((0, 2 * unit))
            self.assertFalse((self.root / "file").exists())
        finally:
            checked.set()
            release.set()
        self.assertTrue(wait_for((self.root / "file").is_file))
        self.assertEqual((self.root / "file").read_bytes(), data)
        stats = proxy.stats()
        self.assertEqual(int(stats["readahead_bytes"]), len(data) - unit)
        self.assertEqual(int(stats["cached_bytes_written"]), len(data))
        self.assertEqual(stats["readahead_stall_retries"], "0")

    def test_single_reader_clones_locally_and_overlaps_setup_and_validation(self):
        unit = 8192 - 24
        armed, handshake, bind, release_bind, read, check, release_read = (threading.Event() for _ in range(7))

        class Startup(StandaloneLink):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tversion and armed.is_set():
                    handshake.set()
                if kind == Tread and payload[-4:] == u32(3 * unit):
                    self.upstream.read_fid = payload[:4]
                if kind == Tstat and payload == getattr(self.upstream, "read_fid", None):
                    check.set()
                return super()._handle(kind, tag, payload, fids)

            def _send_response(self, conn, kind, tag, payload, response):
                if kind == Twalk and armed.is_set() and payload.endswith(s9("file")):
                    bind.set()
                    release_bind.wait(5)
                if kind == Tread and payload[-4:] == u32(3 * unit):
                    read.set()
                    release_read.wait(5)
                super()._send_response(conn, kind, tag, payload, response)

        data = bytes(range(256)) * 65536
        proxy, link, client, row = self.listed_file(Startup, data)
        before = int(proxy.stats()["bytes_read_from_server"])
        walks = link.requests[Twalk]
        client.walk(4, 2, [])
        self.assertEqual(link.requests[Twalk], walks)
        armed.set()
        try:
            send_frame(client.sock, Topen, 100, u32(2) + b"\x00")
            self.assertTrue(bind.wait(1))
            self.assertTrue(handshake.wait(1))
            self.assertEqual(link.opens_by_qid[row["qid_path"]], 0)
        finally:
            release_bind.set()
        self.assertEqual(recv_frame(client.sock)[:2], (Ropen, 100))
        self.assertEqual(link.requests[Twalk], walks + 1)
        self.assertEqual(client.stat(4), row)
        self.assertEqual(link.opens_by_qid[row["qid_path"]], 1)
        try:
            self.submit(client, 101, 0, unit)
            self.assertTrue(read.wait(1))
            self.assertTrue(check.wait(1))  # Stat sent before the data reply arrived.
            self.assertEqual(proxy.stats()["cached_bytes_written"], "0")
        finally:
            release_read.set()
        self.assertEqual(self.read_reply(client), (101, data[:unit]))
        self.assertEqual(link.opens_by_qid[row["qid_path"]], 2)  # One preview needs only one bulk fid.
        self.assertEqual(client.read(2, unit, unit), data[unit:2 * unit])
        self.assertTrue(wait_for(lambda: link.opens_by_qid[row["qid_path"]] == 5))
        self.wait_ranges((0, 6 * unit))
        self.assertEqual(int(proxy.stats()["bytes_read_from_server"]) - before, 6 * unit)
        client.rpc(Tclunk, u32(2))
        self.assertEqual(client.stat(4), row)

    def test_bulk_socket_without_standalone_marker_waits_for_read_before_stat(self):
        armed, denied, returned = (threading.Event() for _ in range(3))
        checks = []

        class PlainSecondary(StandaloneLink):
            def _handle(self, kind, tag, payload, fids):
                if armed.is_set() and kind == Tattach and payload[:4] != u32(1):
                    denied.set()
                    return frame(Rerror, tag, s9("unsupported"))
                if armed.is_set() and kind == Tread:
                    self.upstream.read_fid = payload[:4]
                if kind == Tstat and payload == getattr(self.upstream, "read_fid", None):
                    checks.append(returned.is_set())
                return super()._handle(kind, tag, payload, fids)

            def _send_response(self, conn, kind, tag, payload, response):
                if kind == Tread and armed.is_set():
                    returned.set()
                super()._send_response(conn, kind, tag, payload, response)

        _, link, client, _ = self.listed_file(PlainSecondary, b"hello")
        armed.set()
        client.walk(4, 2, [])
        client.open(2)
        self.assertEqual(client.read(2, 0, 5), b"hello")
        self.assertTrue(denied.is_set())
        self.assertEqual(checks, [True])

    def test_default_stripes_one_stream_across_four_bulk_connections(self):
        unit = 8192 - 11
        data = (bytes(range(251)) * 620)[:19 * unit]
        target = self.stack.enter_context(GateServer({"file": data}, latency_ms=0, max_msize=8192))
        target.hold = None
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        # Build one sequential run before making a twelve-block window available.
        for i in range(6):
            self.assertEqual(client.read(2, i * unit, unit), data[i * unit:(i + 1) * unit])
        self.command(proxy, f"set readahead {12 * unit}", f"readahead set to {12 * unit}")
        target.hold = Tread
        self.submit(client, 100, 6 * unit, unit)
        target.held(1)
        target.release(6 * unit)
        self.assertEqual(self.read_reply(client), (100, data[6 * unit:7 * unit]))
        pending = target.held(12)
        sockets = {conn for conn, tag in pending}
        self.assertEqual(len(sockets), 4)
        with target.seen:
            batches = [sorted(off for (sock, tag), (off, _) in target.pending.items() if sock == conn)
                       for conn in sockets]
        self.assertEqual(sorted(batches), [[i * unit for i in range(start, start + 3)]
                                           for start in range(7, 19, 3)])
        self.assertEqual(client.stat(1)["qid_type"], 0x80)
        self.assertNotIn(target.last_stat_socket, sockets)
        # A demand can join its own batch and finish while the other three
        # sockets are still blocked. Deliver the tagged replies out of order.
        self.submit(client, 101, 7 * unit, unit)
        for i in (9, 8, 7):
            target.release(i * unit)
        self.assertEqual(self.read_reply(client), (101, data[7 * unit:8 * unit]))
        self.wait_ranges((0, 10 * unit))
        target.held(9)
        target.hold = None
        for i in reversed(range(10, 19)):
            target.release(i * unit)
        self.wait_ranges((0, len(data)))
        self.assertTrue(wait_for((self.root / "file").is_file))
        self.assertEqual((self.root / "file").read_bytes(), data)
        self.assertEqual(target.read_count("file"), 19)

    def start_rolling_read(self, short_tail=False):
        unit = 8192 - 11
        size = 10 * unit + 1 if short_tail else 13 * unit
        data = (bytes(range(251)) * 424)[:size]
        target = self.stack.enter_context(GateServer({"file": data}, latency_ms=0, max_msize=8192))
        target.hold = None
        proxy = self.start(target, "--data-connections", "1")
        client = self.client(proxy)
        self.file(client)
        for i in range(6):
            self.assertEqual(client.read(2, i * unit, unit), data[i * unit:(i + 1) * unit])
        self.command(proxy, f"set readahead {6 * unit}", f"readahead set to {6 * unit}")
        target.hold = Tread
        self.submit(client, 100, 6 * unit, unit)
        target.held(1)
        target.release(6 * unit)
        self.assertEqual(self.read_reply(client), (100, data[6 * unit:7 * unit]))
        target.held(3)
        return target, client, proxy, data, unit

    def test_rolling_reads_refill_returned_tags_before_earlier_reads_or_validation(self):
        target, _, _, data, unit = self.start_rolling_read()
        with target.seen:
            first = sorted(off for off, _ in target.pending.values())
        # Returning just the last tag must issue another read, even though
        # the worker collecting this batch is waiting on its first tag.
        target.release(first[-1])
        pending = target.held(3)
        self.assertEqual(len({conn for conn, tag in pending}), 1)
        with target.seen:
            offsets = {off for off, _ in target.pending.values()}
            self.assertEqual(offsets.intersection(first), set(first[:-1]))
            target.hold = Tstat
        for off in offsets:
            target.release(off)
        # Both batches arrived before either post-read stat was returned.
        target.held(2)
        with target.seen:
            self.assertTrue(all(off is None for off, _ in target.pending.values()))
        self.assertEqual(target.read_count("file"), 13)
        self.wait_ranges((0, 7 * unit))
        target.hold = None
        target.release(None)
        target.release(None)
        self.wait_ranges((0, len(data)))
        self.assertTrue(wait_for((self.root / "file").is_file))
        self.assertEqual((self.root / "file").read_bytes(), data)

    def test_rolling_reads_do_not_drain_before_a_short_final_block(self):
        target, _, _, data, unit = self.start_rolling_read(short_tail=True)
        with target.seen:
            first = min(off for off, _ in target.pending.values())
        target.release(first)
        target.held(3)
        with target.seen:
            offsets = {off for off, _ in target.pending.values()}
            self.assertIn(10 * unit, offsets)
            target.hold = None
        for off in offsets:
            target.release(off)
        self.wait_ranges((0, len(data)))
        self.assertTrue(wait_for((self.root / "file").is_file))
        self.assertEqual((self.root / "file").read_bytes(), data)

    @unittest.skipUnless(sys.platform == "linux", "uses a Linux filesystem fault-injection shim")
    def test_rolling_reads_continue_while_first_batch_sync_is_held(self):
        gate = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        shim = gate / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim)], check=True)
        with patch.dict(os.environ, LD_PRELOAD=str(shim), P9_TEST_GATE=str(gate)):
            target, _, proxy, data, unit = self.start_rolling_read()
        # Demand replies can precede their asynchronous cache writes. Only
        # arm the sync gate once all seven demand blocks are durable, while
        # the upstream still holds the first three read-ahead replies.
        self.wait_ranges((0, 7 * unit))
        (gate / "sync").touch()
        try:
            with target.seen:
                first = [off for off, _ in target.pending.values()]
            for off in first:
                target.release(off)
            self.assertTrue(wait_for((gate / "held").exists))
            target.held(3)
            with target.seen:
                second = [off for off, _ in target.pending.values()]
                target.hold = None
            for off in second:
                target.release(off)
            self.assertTrue(wait_for(lambda: int(proxy.stats()["readahead_bytes"]) == 6 * unit))
            self.wait_ranges((0, 7 * unit))
        finally:
            (gate / "sync").unlink()
        self.wait_ranges((0, len(data)))
        self.assertTrue(wait_for((self.root / "file").is_file))
        self.assertEqual((self.root / "file").read_bytes(), data)

    def test_clunk_cancels_rolling_reads_waiting_for_a_free_tag(self):
        target, client, _, _, unit = self.start_rolling_read()
        with target.seen:
            last = max(off for off, _ in target.pending.values())
        target.release(last)
        target.held(3)
        client.rpc(Tclunk, u32(2))
        target.held(0)
        self.wait_ranges((0, 7 * unit))
        self.assertEqual(target.read_count("file"), 11)

    def hold_two_stripes(self):
        unit = 8192 - 11
        data = (bytes(range(251)) * 98)[:3 * unit]
        target = self.stack.enter_context(ReadaheadGate({"file": data}, latency_ms=0, max_msize=8192))
        proxy = self.start(target, "--data-connections", "2", "--pipeline-depth", "2", readahead=None)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 0, unit), data[:unit])
        self.assertEqual(len({conn for conn, tag in target.held(2)}), 2)
        return target, client, data, unit, proxy

    def test_clunk_flushes_every_active_bulk_socket(self):
        target, client, _, unit, _ = self.hold_two_stripes()
        client.rpc(Tclunk, u32(2))
        target.held(0)
        self.wait_ranges((0, unit))
        self.assertFalse((self.root / "file").exists())

    def test_failed_bulk_socket_retries_its_range_on_healthy_socket(self):
        target, _, data, unit, _ = self.hold_two_stripes()
        with target.seen:
            by_offset = {offset: key for key, (offset, _) in target.pending.items()}
            failed, tag = by_offset[unit]
            healthy, _ = by_offset[2 * unit]
            self.assertIsNot(failed, healthy)
            del target.pending[failed, tag]
            failed.sendall(frame(Rerror, tag, s9("read failed")))
        target.release(2 * unit)
        self.assertIs(target.held(1)[0][0], healthy)
        target.release(unit)
        self.wait_ranges((0, len(data)))
        self.assertTrue(wait_for((self.root / "file").is_file))
        self.assertEqual((self.root / "file").read_bytes(), data)
        self.assertEqual(target.connection_count, 3)

    def stalled_stripe(self):
        target, client, data, unit, proxy = self.hold_two_stripes()
        with target.seen:
            by_offset = {offset: key for key, (offset, _) in target.pending.items()}
            slow, tag = by_offset[unit]
            healthy, _ = by_offset[2 * unit]
            _, reply = target.pending.pop((slow, tag))
        target.release(2 * unit)
        self.wait_ranges((0, unit), (2 * unit, len(data)))
        self.submit(client, 100, unit, unit)
        self.assertTrue(wait_for(lambda: int(proxy.stats()["readahead_waits"]) == 1))
        return target, client, data, unit, proxy, healthy, slow, reply

    def test_stalled_stripe_retries_on_idle_socket_before_rpc_timeout(self):
        target, client, data, unit, proxy, healthy, _, _ = self.stalled_stripe()
        self.assertIs(target.held(1)[0][0], healthy)
        target.hold = Tstat
        target.release(unit)
        self.assertIs(target.held(1)[0][0], healthy)
        self.wait_ranges((0, unit), (2 * unit, len(data)))
        target.release(None)
        self.assertEqual(self.read_reply(client), (100, data[unit:2 * unit]))
        proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), data)
        self.assertEqual(target.connection_count, 3)
        self.assertEqual(target.read_count("file"), 4)
        stats = proxy.stats()
        self.assertEqual(stats["readahead_stall_retries"], "1")
        self.assertGreaterEqual(int(stats["readahead_wait_us"]), 1_000_000)

    def test_stalled_stripe_retry_checks_revision(self):
        target, client, data, unit, _, healthy, _, _ = self.stalled_stripe()
        self.assertIs(target.held(1)[0][0], healthy)
        target.files["file"].version = 17
        target.files["file"].data = b"z" * len(data)
        target.hold = None
        target.release(unit)  # Old Rread, new revision at the retry's Tstat.
        self.assertEqual(self.read_reply(client), (100, b"z" * unit))
        self.assertFalse((self.root / "file").exists())

    def test_slow_partial_frame_is_progress_not_a_stalled_stripe(self):
        target, client, data, unit, proxy, _, slow, reply = self.stalled_stripe()
        # Deliver part of one frame on either side of the stall check.
        # No complete Rread is available during the first second.
        for pos in range(0, 6000, 2000):
            slow.sendall(reply[pos:pos + 2000])
            time.sleep(0.4)
        slow.sendall(reply[6000:])
        self.assertEqual(self.read_reply(client), (100, data[unit:2 * unit]))
        self.assertEqual(proxy.stats()["readahead_stall_retries"], "0")
        self.assertEqual(target.read_count("file"), 3)

    def test_changed_revision_on_one_socket_retires_all_stripes(self):
        target, client, data, unit, _ = self.hold_two_stripes()
        # The last socket returns old bytes, then sees a changed revision at
        # Tstat. The earlier block must be flushed and the first fill retired.
        target.files["file"].data = b"y" * len(data)
        target.files["file"].version = 17
        target.release(2 * unit)
        target.held(0)
        self.wait_ranges()
        self.assertFalse((self.root / "file").exists())
        target.hold = None
        client.rpc(Tclunk, u32(2))
        self.file(client)
        self.assertEqual(client.read(2, 0, unit), b"y" * unit)

    def test_full_size_readahead_frames_share_one_post_read_stat(self):
        mib = 1024 * 1024
        data = b"x" * (7 * mib)
        target = self.stack.enter_context(ReadaheadGate({"file": data}, latency_ms=0, max_msize=mib + 11))
        target.hold = None
        client = self.client(self.start(target, readahead=None), msize=mib + 11)
        self.file(client)
        self.assertEqual(client.read(2, 0, mib), data[:mib])
        self.wait_ranges((0, 3 * mib))
        stats = target.stat_count("file")
        target.hold = Tread
        self.assertEqual(client.read(2, mib, mib), data[mib:2 * mib])
        target.held(3)
        self.assertEqual(target.stat_count("file"), stats)
        target.hold = None
        for offset in (5 * mib, 4 * mib, 3 * mib):
            target.release(offset)
        self.wait_ranges((0, 6 * mib))
        self.assertEqual(target.stat_count("file"), stats + 1)

    def test_default_readahead_doubles_sequential_reads_up_to_64_mib(self):
        mib = 1024 * 1024
        data = bytes(112 * mib)
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0, max_msize=mib + 24))
        proxy = self.start(target, readahead=None)
        client = self.client(proxy, msize=mib + 24)
        self.file(client)
        position = 0
        for consumed, ahead in [(1, 2), (2, 4), (32, 64), (33, 64)]:
            while position < consumed * mib:
                chunk = client.read(2, position, min(mib, consumed * mib - position))
                self.assertTrue(chunk)
                self.assertEqual(chunk, data[position:position + len(chunk)])
                position += len(chunk)
            self.wait_ranges((0, (consumed + ahead) * mib), timeout=15)

        # A distant seek starts over. A new open at the next contiguous
        # offset has its own history even though the bytes are already local.
        seek = 104 * mib
        self.assertEqual(client.read(2, seek, 4096), data[seek:seek + 4096])
        self.wait_ranges((0, 97 * mib), (seek, seek + 3 * 4096))
        self.file(client, fid=3)
        self.assertEqual(client.read(3, seek + 4096, 4096), data[seek + 4096:seek + 8192])
        self.wait_ranges((0, 97 * mib), (seek, seek + 4 * 4096))
        self.assertFalse((self.root / "file").exists())

    def test_out_of_order_replies_grow_readahead_when_the_gap_closes(self):
        data = bytes(range(251)) * 24
        target = self.stack.enter_context(GateServer({"file": data}, latency_ms=0, max_msize=512))
        client = self.client(self.start(target, readahead="8kb"))
        self.file(client)
        for i in range(3):
            self.submit(client, 100 + i, i * 501, 501)
        target.held(3)
        for i in (2, 1):
            target.release(i * 501)
            self.assertEqual(self.read_reply(client), (100 + i, data[i * 501:(i + 1) * 501]))
        self.assertEqual(target.read_count("file"), 3)
        target.hold = None
        target.release(0)
        self.assertEqual(self.read_reply(client), (100, data[:501]))
        self.wait_ranges((0, 3 * 1503))

    def test_runtime_readahead_cap_applies_to_the_current_run(self):
        data = bytes(range(250)) * 2
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 0, 32), data[:32])
        self.wait_ranges((0, 32))
        self.command(proxy, "set readahead 17", "readahead set to 17")
        self.assertEqual(client.read(2, 32, 16), data[32:48])
        self.wait_ranges((0, 65))
        self.command(proxy, "set readahead 128", "readahead set to 128")
        self.assertEqual(client.read(2, 48, 1), data[48:49])
        self.wait_ranges((0, 147))

    def test_short_demand_reply_only_grows_readahead_by_bytes_delivered(self):
        class Short(FileServer):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tread:
                    fid, offset, count = struct.unpack("<IQI", payload)
                    if offset == 0:
                        payload = u32(fid) + u64(offset) + u32(min(count, 7))
                return super()._handle(kind, tag, payload, fids)

        data = bytes(range(250)) * 2
        target = self.stack.enter_context(Short({"file": data}, latency_ms=0))
        client = self.client(self.start(target, readahead="4kb"))
        self.file(client)
        self.assertEqual(client.read(2, 0, 100), data[:7])
        self.wait_ranges((0, 21))
        self.assertEqual(client.read(2, 7, 3), data[7:10])
        self.wait_ranges((0, 30))

    def test_late_file_readahead_cannot_restore_ranges_after_a_write(self):
        data = b"x" * 8192
        target = self.stack.enter_context(ReadaheadGate({"file": data}, latency_ms=0, max_msize=512))
        proxy = self.start(target, readahead="4kb")
        reader, writer = self.client(proxy), self.client(proxy)
        self.file(reader)
        self.assertEqual(reader.read(2, 0, 501), data[:501])
        target.held(2)
        self.submit(reader, 100, 501, 102)
        self.assertEqual(reader.rpc(Tstat, u32(1))[0], Rstat)
        self.file(writer, mode=1)
        writer.rpc(Twrite, u32(2) + u64(600) + u32(3) + b"new")
        with target.seen:
            offsets = [o for o, _ in target.pending.values()]
        target.hold = None
        for offset in offsets:
            target.release(offset)
        self.assertEqual(self.read_reply(reader), (100, data[501:600] + b"new"))
        self.assertEqual(reader.read(2, 600, 3), b"new")
        self.assertFalse((self.root / "file").exists())

    def test_background_short_read_preserves_holes_between_tagged_offsets(self):
        class Short(FileServer):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tread:
                    fid, offset, count = struct.unpack("<IQI", payload)
                    if offset == 501:
                        payload = u32(fid) + u64(offset) + u32(min(count, 19))
                return super()._handle(kind, tag, payload, fids)

        data = bytes(range(251)) * 12
        target = self.stack.enter_context(Short({"file": data}, latency_ms=0, max_msize=512))
        client = self.client(self.start(target, readahead="4kb"))
        self.file(client)
        self.assertEqual(client.read(2, 0, 501), data[:501])
        self.wait_ranges((0, 1503))
        self.assertEqual(client.read(2, 501, 501), data[501:1002])
        self.assertEqual(client.read(2, 1002, 501), data[1002:1503])
        public = self.root / "file"
        self.assertTrue(wait_for(public.is_file))
        self.assertEqual(public.read_bytes(), data)

    def test_restart_checks_blocks_if_publication_preceded_identity_commit(self):
        data = b"abcdefgh"
        target = self.stack.enter_context(FileServer({"file": data}, latency_ms=0))
        proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        self.assertEqual(reader.read(2, 0, 4), data[:4])
        self.assertEqual(reader.read(2, 4, 4), data[4:])
        proxy.wait_cache_writes()
        reader.close()
        proxy.proc.terminate()
        proxy.proc.wait(5)
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            db.execute("UPDATE files SET staged=1, ino=ino+1, ctime=ctime-1")
            db.commit()
        proxy = self.start(target)
        reader = self.client(proxy)
        self.file(reader)
        self.assertEqual(proxy.stats()["block_checks"], "0")
        self.assertEqual(reader.read(2, 0, 1), data[:1])
        self.assertEqual(proxy.stats()["block_checks"], "1")
        self.assertEqual(reader.read(2, 4, 4), data[4:])
        self.assertEqual(proxy.stats()["block_checks"], "2")
        self.assertEqual(target.read_count("file"), 2)
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertEqual(db.execute("SELECT staged,check_blocks FROM files").fetchone(), (0, 0))

    def test_restart_publishes_an_already_complete_staged_download(self):
        contents = b"downloaded"
        target = self.stack.enter_context(FileServer({"file": contents}, latency_ms=0))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 0, len(contents)), contents)
        proxy.wait_cache_writes()
        client.close()
        proxy.proc.terminate()
        proxy.proc.wait(5)
        public = self.root / "file"
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            row = db.execute("SELECT id FROM files WHERE path='file'").fetchone()
            staged = self.root / ".p9-proxy-partials" / f"{row[0]}.part"
            public.rename(staged)
            db.execute("UPDATE files SET staged=1,ctime=?,ns=?", divmod(staged.stat().st_ctime_ns, 10**9))
            db.commit()
        client = self.client(self.start(target))
        self.assertEqual(public.read_bytes(), contents)
        self.file(client)
        self.assertEqual(client.read(2, 0, len(contents)), contents)
        self.assertEqual(target.read_count("file"), 1)

    def test_metadata_overtakes_pipelined_reads_and_flush_releases_tag(self):
        target = self.stack.enter_context(GateServer({"file": b"abcdef"}))
        client = self.client(self.start(target, "--data-connections", "1", "--pipeline-depth", "2"))
        self.file(client)
        self.submit(client, 101, 0)
        self.submit(client, 102, 1)
        pending = target.held(2)
        self.assertEqual(pending[0][0], pending[1][0])
        self.assertNotEqual(pending[0][1], pending[1][1])
        self.assertEqual(client.stat(1)["qid_type"], 0x80)
        self.assertIsNot(target.last_stat_socket, pending[0][0])
        target.release(1)
        self.assertEqual(self.read_reply(client), (102, b"b"))
        self.assertEqual(client.rpc(Tflush, u16(101), tag=103)[0], Rflush)
        self.assertEqual(client.rpc(Tstat, u32(1), tag=101)[0], Rstat)
        target.held(0)
        self.assertEqual(target.connection_count, 2)

    def test_serial_target_reads_do_not_hold_up_control(self):
        class SerialTarget(FileServer):
            def __init__(self):
                super().__init__({"file": b"data"})
                self.read_started = threading.Event()
                self.release = threading.Event()

            def _handle(self, kind, tag, payload, fids):
                if kind == Tread:
                    self.read_started.set()
                    if not self.release.wait(3):
                        return frame(Rerror, tag, s9("control never released bulk read"))
                return super()._handle(kind, tag, payload, fids)

        target = self.stack.enter_context(SerialTarget())
        client = self.client(self.start(target))
        self.file(client)
        self.submit(client, 101, 0, 4)
        self.assertTrue(target.read_started.wait(3))
        try:
            self.assertEqual(client.stat(2)["length"], 4)
            client.walk(1, 3, ["file"])
            client.open(3)
        finally:
            target.release.set()
        self.assertEqual(self.read_reply(client), (101, b"data"))

    def test_multiple_connections_and_pipeline_limit(self):
        target = self.stack.enter_context(GateServer({"file": b"abcd"}))
        client = self.client(self.start(target, "--data-connections", "2", "--pipeline-depth", "1"))
        self.file(client)
        for offset in range(3):
            self.submit(client, 100 + offset, offset)
        pending = target.held(2)
        self.assertNotEqual(pending[0][0], pending[1][0])
        with target.seen:
            self.assertFalse(target.seen.wait_for(lambda: len(target.pending) == 3, 0.1))
            offset = next(iter(target.pending.values()))[0]
        target.release(offset)
        self.read_reply(client)
        target.held(2)
        with target.seen:
            remaining = [off for off, _ in target.pending.values()]
        for off in remaining:
            target.release(off)
        self.read_reply(client)
        self.read_reply(client)
        self.assertEqual(target.connection_count, 3)
        target.hold = None
        for offset in range(3):
            self.assertEqual(client.read(2, offset, 1), bytes([97 + offset]))
        self.assertEqual(target.read_count("file"), 3)

    def test_read_ahead_reuse_switch_and_plain_split(self):
        target = self.stack.enter_context(FileServer({"file": b"abcdef"}))
        for options, count in [((), 2), (("--reuse-connections",), 2), (("--no-reuse-connections",), 4)]:
            baseline = target.connection_count
            client = self.client(self.start(target, *options, cache=False))
            self.file(client)
            for offset in range(3):
                self.assertEqual(client.read(2, offset, 1), bytes([97+offset]))
            self.assertEqual(target.connection_count - baseline, count)

    def test_validation_can_be_flushed_and_tag_reused(self):
        target = self.stack.enter_context(GateServer({"file": b"bytes"}))
        client = self.client(self.start(target))
        self.file(client)
        target.hold = Tstat
        self.submit(client, 200, 0)
        target.held(1)
        self.assertEqual(client.rpc(Tflush, u16(200), tag=201)[0], Rflush)
        target.hold = None
        self.assertEqual(client.rpc(Tstat, u32(2), tag=200)[0], Rstat)

    def test_adaptive_expiry_and_zero_across_reopens(self):
        now = int(time.time())
        recent = MockNode(b"old", mtime=now - 15, version=5)
        stable = MockNode(b"old", mtime=now - 86400, version=6)
        target = self.stack.enter_context(FileServer({"recent": recent, "stable": stable}))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client, 2, ["recent"])
        self.file(client, 3, ["stable"])
        self.assertEqual(client.read(2, 0, 3), b"old")
        self.assertEqual(client.read(3, 0, 3), b"old")
        stable_stats = target.stat_count("stable")
        recent.data = stable.data = b"new"
        recent.mtime += 1
        stable.mtime += 1
        deadline = time.monotonic() + 7
        while time.monotonic() < deadline:
            client.rpc(Tclunk, u32(2))
            self.file(client, 2, ["recent"])
            if client.read(2, 0, 3) == b"new":
                break
            time.sleep(0.4)
        else:
            self.fail("reopening renewed the recent file's metadata")
        self.assertEqual(client.read(3, 0, 3), b"old")
        self.assertEqual(target.stat_count("stable"), stable_stats)
        self.command(proxy, "set stat-expiry 0s", "stat-expiry set to 0")
        self.assertEqual(client.read(3, 0, 3), b"new")
        count = target.stat_count("stable")
        for _ in range(2):
            self.assertEqual(client.read(3, 0, 3), b"new")
        self.assertEqual(target.stat_count("stable"), count + 2)

    def test_qid_revision_and_replacement_drop_every_range(self):
        node = MockNode(b"abcdef", version=9)
        target = self.stack.enter_context(FileServer({"file": node}))
        client = self.client(self.start(target, "--stat-expiry", "1s"))
        self.file(client)
        for offset in (0, 4):
            self.assertEqual(client.read(2, offset, 2), node.data[offset:offset+2])
        node.data, node.version = b"ABCDEF", 10
        time.sleep(1.05)
        self.assertTrue(wait_for(lambda: client.stat(2)["qid_version"] == 10))
        self.assertEqual(client.read(2, 4, 2), b"EF")
        self.assertEqual(client.read(2, 0, 2), b"AB")
        client.rpc(Tclunk, u32(2))
        target.files["file"] = MockNode(b"uvwxyz", mtime=node.mtime, path_id=77, version=10)
        self.file(client)
        self.assertEqual(client.read(2, 0, 2), b"uv")

    def test_inflight_fill_cannot_republish_after_write(self):
        node = MockNode(b"old", path_id=25)
        target = self.stack.enter_context(GateServer({"file": node, "alias": node}))
        proxy = self.start(target)
        reader, writer = self.client(proxy), self.client(proxy)
        self.file(reader)
        self.file(writer, names=["alias"], mode=1)
        self.submit(reader, 101, 0, 3)
        target.held(1)
        self.assertEqual(writer.rpc(Twrite, u32(2) + u64(0) + u32(3) + b"new")[0], Rwrite)
        target.hold = None
        target.release(0)
        self.read_reply(reader)
        self.assertEqual(reader.read(2, 0, 3), b"new")
        proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), b"new")

    def test_invalidation_updates_live_length_and_preserves_unowned_files(self):
        target = self.stack.enter_context(FileServer({"file": b"abc"}))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 0, 3), b"abc")
        target.files["file"].data = b"abcdef"
        self.command(proxy, "invalidate file", "invalidated file")
        self.assertEqual(client.read(2, 3, 3), b"def")
        other = self.root / "unrelated"
        other.write_bytes(b"keep")
        self.command(proxy, "invalidate all", "invalidated all")
        self.assertEqual(other.read_bytes(), b"keep")
        self.assertFalse((self.root / "file").exists())
        self.assertEqual(client.read(2, 0, 3), b"abc")

    def test_long_path_and_sparse_ranges_survive_restart(self):
        parts = [c * 90 for c in "abc"]
        key = "/".join(parts)
        node = MockNode(b"abcdefgh", path_id=88)
        target = self.stack.enter_context(FileServer({
            parts[0]: MockNode(is_dir=True), "/".join(parts[:2]): MockNode(is_dir=True), key: node,
        }))
        mirror = self.root.joinpath(*parts)
        mirror.parent.mkdir(parents=True)
        mirror.write_bytes(b"00000000")
        os.utime(mirror, (node.mtime, node.mtime))
        for iteration in range(2):
            proxy = self.start(target)
            client = self.client(proxy)
            self.file(client, names=parts)
            self.assertEqual(client.read(2, 0, 2), b"ab")
            self.assertEqual(client.read(2, 6, 2), b"gh")
            self.assertEqual(target.read_count(key), 2)
            proxy.wait_cache_writes()
            client.close()
            proxy.proc.terminate()
            proxy.proc.wait(3)

    def test_attachment_namespaces(self):
        class Trees(FileServer):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tattach:
                    fid = struct.unpack_from("<I", payload)[0]
                    _, end = read_string(payload, 8)
                    tree, _ = read_string(payload, end)
                    fids[fid] = tree
                    return frame(Rattach, tag, self._qid_payload(tree))
                return super()._handle(kind, tag, payload, fids)
        tree_nodes = {}
        for name, content in [("one", b"red"), ("two", b"tan")]:
            tree_nodes[name] = MockNode(is_dir=True, path_id=10)
            tree_nodes[name+"/file"] = MockNode(content, path_id=11)
        target = self.stack.enter_context(Trees(tree_nodes))
        proxy = self.start(target)
        for tree, data in [("one", b"red"), ("two", b"tan"), ("one", b"red")]:
            client = self.client(proxy, tree=tree)
            self.file(client)
            self.assertEqual(client.read(2, 0, 3), data)

        writer = self.client(proxy, tree="one")
        self.file(writer, 5, mode=1)
        writer.rpc(Twrite, u32(5) + u64(0) + u32(3) + b"sky")
        other = self.client(proxy, tree="two")
        self.file(other)
        self.assertEqual(other.read(2, 0, 3), b"tan")
        self.assertEqual(target.read_count("two/file"), 1)

    def test_authenticated_fids_stay_on_original_session(self):
        class Authenticated(FileServer):
            def _handle(self, kind, tag, payload, fids):
                if kind == Tauth:
                    afid = struct.unpack_from("<I", payload)[0]
                    fids[afid] = "auth"
                    return frame(Tauth + 1, tag, qid_bytes(0x08, 0, 90))
                if kind == Tattach:
                    _, afid = struct.unpack_from("<II", payload)
                    if fids.get(afid) != "auth":
                        return frame(Rerror, tag, s9("attach requires auth"))
                return super()._handle(kind, tag, payload, fids)
        target = self.stack.enter_context(Authenticated({"file": b"ok"}))
        proxy = self.start(target)
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", proxy.port)))
        client.version()
        self.assertEqual(client.rpc(Tauth, u32(9) + s9("u") + s9(""))[0], Tauth + 1)
        self.assertEqual(client.rpc(Tattach, u32(1) + u32(9) + s9("u") + s9(""))[0], Rattach)
        self.file(client)
        self.submit(client, 111, 0)
        self.submit(client, 112, 1)
        self.assertEqual(dict([self.read_reply(client), self.read_reply(client)]), {111: b"o", 112: b"k"})
        self.assertEqual(target.connection_count, 1)
        self.assertFalse((self.root / "file").exists())

    def test_unavailable_mirror_does_not_change_read_data(self):
        target = self.stack.enter_context(FileServer({"file": b"abcdef"}))
        proxy = self.start(target)
        (self.root / "file").mkdir()
        client = self.client(proxy)
        self.file(client)
        self.assertEqual(client.read(2, 0, 3), b"abc")
        self.assertEqual(client.read(2, 3, 3), b"def")
        self.assertTrue((self.root / "file").is_dir())
        self.assertEqual(target.read_count("file"), 2)

    def test_target_open_decision_is_preserved(self):
        class StrictOpen(FileServer):
            allow = True
            def _handle(self, kind, tag, payload, fids):
                fid = struct.unpack_from("<I", payload)[0] if len(payload) >= 4 else None
                if kind == Topen:
                    if not self.allow:
                        return frame(Rerror, tag, s9("read permission denied"))
                    fids["readable", fid] = True
                if kind == Tread and ("readable", fid) not in fids:
                    return frame(Rerror, tag, s9("fid is not open"))
                return super()._handle(kind, tag, payload, fids)
        target = self.stack.enter_context(StrictOpen({"file": b"ok"}))
        proxy = self.start(target)
        first = self.client(proxy)
        self.file(first)
        self.assertEqual(first.read(2, 0, 2), b"ok")
        target.allow = False
        second = self.client(proxy)
        second.walk(1, 2, ["file"])
        with self.assertRaisesRegex(AssertionError, "permission denied"):
            second.open(2)
        with self.assertRaisesRegex(AssertionError, "fid is not open"):
            second.read(2, 0, 2)

    def test_failed_secondary_open_uses_original_fid(self):
        class SingleOpen(FileServer):
            opened = False
            def _handle(self, kind, tag, payload, fids):
                if kind == Topen:
                    if self.opened:
                        return frame(Rerror, tag, s9("file already open"))
                    self.opened = True
                return super()._handle(kind, tag, payload, fids)
        target = self.stack.enter_context(SingleOpen({"file": b"ok"}))
        client = self.client(self.start(target))
        self.file(client)
        self.assertEqual(client.read(2, 0, 2), b"ok")
        self.assertEqual(client.read(2, 0, 2), b"ok")
        self.assertEqual(target.connection_count, 2)
        self.assertFalse((self.root / "file").exists())

    def test_proxy_to_standalone_uses_original_object_after_rename(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        name = export / "file"
        name.write_bytes(b"old")
        target = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        proxy = self.start(target)
        client = self.client(proxy)
        self.file(client)
        # Ensure the checked parent has published the original pathname
        # before a secondary walk can discover its replacement.
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertTrue(wait_for(lambda: db.execute(
                "SELECT 1 FROM metadata WHERE path='' AND kind=1 AND checked=1").fetchone()))
        name.rename(export / "saved")
        name.write_bytes(b"new")
        self.assertEqual(client.read(2, 0, 3), b"old")
        self.assertFalse((self.root / "file").exists())
        self.file(client, 3)
        self.assertEqual(client.read(3, 0, 3), b"new")
        proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), b"new")
        self.assertEqual(client.read(2, 0, 3), b"old")
        self.assertEqual((self.root / "file").read_bytes(), b"new")

    def test_standalone_fid_pins_file_across_rename(self):
        path = self.root / "file"
        path.write_bytes(b"first")
        (self.root / "link").symlink_to(path)
        proxy = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(self.root)]))
        client = self.client(proxy)
        client.walk(1, 2, ["link"])
        path.rename(self.root / "saved")
        path.write_bytes(b"replacement")
        self.assertEqual(client.stat(2)["length"], 5)
        client.open(2)
        self.assertEqual(client.read(2, 0, 20), b"first")
