"""Tagged requests must keep moving while a cache write is waiting."""
import socket
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from contextlib import ExitStack, closing
from pathlib import Path

from p9_testlib import (
    MockNode, P9Client, P9Error, ProxyProcess, Rclunk, Rflush, Rread, Rstat, Rwrite,
    Tclunk, Tflush, Topen, Tread, Tstat, Twrite, frame, recv_frame, send_frame, u16, u32, u64, wait_for,
)
from test_cache_channels import FileServer, GateServer


def write(data=b"new"):
    return u32(2) + u64(0) + u32(len(data)) + data


def read(fid):
    return u32(fid) + u64(0) + u32(3)


class LostReply(FileServer):
    """Accept a write, allow another connection to read, apply it and disconnect."""

    def __init__(self, files, **kwargs):
        super().__init__(files, **kwargs)
        self.arrived = threading.Event()
        self.release = threading.Event()

    def _handle(self, kind, tag, payload, fids):
        if kind == Twrite:
            self.arrived.set()
            if not self.release.wait(8):
                raise AssertionError("test did not release write")
        return super()._handle(kind, tag, payload, fids)

    def _send_response(self, conn, kind, tag, payload, response):
        if kind == Twrite:
            conn.shutdown(socket.SHUT_RDWR)
            return
        super()._send_response(conn, kind, tag, payload, response)


class WriteStalls(unittest.TestCase):
    def start(self, server=FileServer):
        stack = self.stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = root / "mirror"
        # Even an unchanged QID, length and mtime cannot prove old data is good.
        node = MockNode(data=b"old", path_id=42, version=3)
        self.origin = stack.enter_context(server(
            {"file": node, "alias": node, "warm": b"hit", "cold": b"abc"}, latency_ms=0))
        self.args = ["--root", str(self.root), "--readahead", "0", "--metadata-readahead", "0",
                     "--no-lookup-cache", f"127.0.0.1:{self.origin.port}"]
        self.proxy = stack.enter_context(ProxyProcess(self.args, unix=root / "proxy"))
        self.client = self.connect(self.proxy)

    def connect(self, proxy):
        client = self.stack.enter_context(closing(P9Client(proxy.unix, timeout=2)))
        client.version()
        client.attach()
        for fid, name in enumerate(("file", "warm", "cold", "file", "alias"), 2):
            client.walk(1, fid, [name])
            client.open(fid, int(fid == 2))
        return client

    def lock_index(self):
        db = self.stack.enter_context(closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")))
        db.execute("BEGIN IMMEDIATE")
        return db

    def active(self, proxy):
        proc = proxy.proc
        proc.stdin.write("list active\n")
        proc.stdin.flush()
        count = int(proc.stdout.readline().split()[1])
        return [proc.stdout.readline().strip() for _ in range(count)]

    def check_unrelated(self, kind, payload, expected):
        self.start()
        client = self.client
        self.assertEqual(client.read(3, 0, 3), b"hit")
        self.proxy.wait_cache_writes()
        db = self.lock_index()
        client.sock.sendall(frame(kind, 101, payload) + frame(Tread, 102, read(3)) + frame(Tclunk, 103, u32(6)))
        # Both replies must arrive before releasing the SQLite writer.
        self.assertCountEqual([recv_frame(client.sock), recv_frame(client.sock)],
                              [(Rread, 102, u32(3) + b"hit"), (Rclunk, 103, b"")])
        self.assertEqual(self.origin.requests[Twrite], 0)
        db.rollback()
        self.assertEqual(recv_frame(client.sock)[:2], (expected, 101))

    def test_write_wait_allows_unrelated_requests(self):
        self.check_unrelated(Twrite, write(), Rwrite)

    def test_stat_wait_allows_unrelated_replies(self):
        self.check_unrelated(Tstat, u32(4), Rstat)

    def test_validation_wait_allows_unrelated_replies(self):
        self.check_unrelated(Tread, read(4), Rread)

    def test_flush_unsent_write_and_reuse_tags(self):
        self.start()
        db = self.lock_index()
        c = self.client
        c.sock.sendall(frame(Twrite, 101, write()) + frame(Twrite, 102, write(b"two")))
        self.assertEqual(c.rpc(Tflush, u16(102)), (Rflush, b""))
        self.assertEqual(c.rpc(Tflush, u16(101)), (Rflush, b""))
        self.assertEqual(c.rpc(Tclunk, u32(6), tag=101), (Rclunk, b""))
        db.rollback()
        self.assertEqual(c.rpc(Twrite, write(b"yes"), tag=102), (Rwrite, u32(3)))
        self.assertEqual(self.origin.requests[Twrite], 1)
        self.assertEqual(self.origin.files["file"].data, b"yes")

    def test_pipelined_writes_preserve_fid_order(self):
        self.start(GateServer)
        self.origin.hold = Twrite
        c = self.client
        db = self.lock_index()
        epoch = db.execute("SELECT epoch FROM state").fetchone()[0]
        c.sock.sendall(frame(Twrite, 101, write()) + frame(Twrite, 102, write(b"two")) +
                       frame(Tclunk, 103, u32(2)))
        db.rollback()
        # A response barrier here would deadlock against the gate.
        self.origin.held(2)
        self.assertEqual(db.execute("SELECT epoch FROM state").fetchone()[0], epoch + 1)
        self.assertEqual(self.origin.files["file"].data, b"two")
        self.assertEqual(recv_frame(c.sock), (Rclunk, 103, b""))
        self.origin.release(None)
        self.assertEqual(recv_frame(c.sock), (Rwrite, 101, u32(3)))
        self.assertEqual(c.read(5, 0, 3), b"two")
        self.proxy.wait_cache_writes()
        self.assertFalse((self.root / "file").exists())
        self.origin.release(None)
        self.assertEqual(recv_frame(c.sock), (Rwrite, 102, u32(3)))
        self.assertEqual(c.read(5, 0, 3), b"two")
        self.proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), b"two")

    def test_flush_received_stat_and_reuse_tag_while_writer_is_locked(self):
        self.start()
        c = self.client
        db = self.lock_index()
        send_frame(c.sock, Tstat, 101, u32(4))

        self.assertTrue(wait_for(lambda: any("SQLite writer (save stat)" in row
                                            for row in self.active(self.proxy))))
        self.assertEqual(c.rpc(Tflush, u16(101)), (Rflush, b""))
        self.assertEqual(c.rpc(Tclunk, u32(6), tag=101), (Rclunk, b""))
        db.rollback()
        self.assertEqual(c.rpc(Twrite, write()), (Rwrite, u32(3)))

    def test_truncating_open_can_be_flushed_before_forwarding(self):
        self.start()
        c = self.client
        c.walk(1, 7, ["file"])
        db = self.lock_index()
        opens = self.origin.requests[Topen]
        send_frame(c.sock, Topen, 101, u32(7) + bytes([0x11]))
        self.assertEqual(c.rpc(Tflush, u16(101)), (Rflush, b""))
        db.rollback()
        self.assertEqual(c.rpc(Twrite, write()), (Rwrite, u32(3)))
        self.assertEqual(self.origin.requests[Topen], opens)

    def test_origin_eof_preserves_a_complete_deferred_stat(self):
        self.start(GateServer)
        self.origin.hold = Tstat
        c = self.client
        db = self.lock_index()
        send_frame(c.sock, Tstat, 101, u32(4))
        [(conn, _)] = self.origin.held(1)
        self.origin.release(None)
        conn.shutdown(socket.SHUT_WR)
        db.rollback()
        self.assertEqual(recv_frame(c.sock)[:2], (Rstat, 101))
        self.assertEqual(c.sock.recv(1), b"")

    def test_failed_invalidation_never_reaches_origin(self):
        self.start()
        c = self.client
        self.assertEqual(c.read(5, 0, 3), b"old")
        self.proxy.wait_cache_writes()
        db = self.lock_index()
        c.sock.settimeout(9)
        with self.assertRaisesRegex(P9Error, "cache invalidation failed"):
            c.rpc(Twrite, write())
        self.assertEqual(self.origin.requests[Twrite], 0)
        self.assertEqual(self.origin.files["file"].data, b"old")
        db.rollback()
        self.assertEqual(c.rpc(Twrite, write()), (Rwrite, u32(3)))
        self.assertEqual(c.read(5, 0, 3), b"new")

    def test_lost_reply_cannot_leave_a_refilled_mirror(self):
        self.start(LostReply)
        r = self.client
        w = self.connect(self.proxy)
        for fid in (5, 6):
            self.assertEqual(r.read(fid, 0, 3), b"old")
        self.proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), b"old")
        send_frame(w.sock, Twrite, 101, write())
        self.addCleanup(self.origin.release.set)
        self.assertTrue(self.origin.arrived.wait(3))
        for fid in (5, 6):
            self.assertEqual(r.read(fid, 0, 3), b"old")
            r.stat(fid)
        self.proxy.wait_cache_writes()
        for name in ("file", "alias"):
            self.assertFalse((self.root / name).exists())
        self.origin.release.set()
        with self.assertRaises((EOFError, ConnectionResetError)):
            recv_frame(w.sock)
        self.assertEqual(self.origin.files["file"].data, b"new")
        self.assertEqual(r.read(5, 0, 3), b"new")
        self.proxy.proc.terminate()
        self.proxy.proc.wait(5)
        p = self.stack.enter_context(ProxyProcess(self.args, unix=self.root.parent / "restarted"))
        self.assertEqual(self.connect(p).read(6, 0, 3), b"new")

    def test_client_disconnect_before_origin_applies_write_survives_restart(self):
        self.start(LostReply)
        r = self.client
        w = self.connect(self.proxy)
        self.assertEqual(r.read(5, 0, 3), b"old")
        self.proxy.wait_cache_writes()
        send_frame(w.sock, Twrite, 101, write())
        self.addCleanup(self.origin.release.set)
        self.assertTrue(self.origin.arrived.wait(3))
        w.close()
        self.assertTrue(wait_for(lambda: self.proxy.stats()["unresolved_writes"] == "1"))
        self.assertEqual(r.read(5, 0, 3), b"old")
        self.proxy.wait_cache_writes()
        self.assertFalse((self.root / "file").exists())
        self.proxy.proc.kill()
        self.proxy.proc.wait(5)
        p = self.stack.enter_context(ProxyProcess(self.args, unix=self.root.parent / "restarted"))
        self.assertEqual(p.stats()["unresolved_writes"], "1")
        self.assertTrue(any(job.startswith("unresolved write ") and job.endswith("  file")
                            for job in self.active(p)))
        r = self.connect(p)
        self.assertEqual(r.read(6, 0, 3), b"old")
        self.origin.release.set()
        self.assertTrue(wait_for(lambda: self.origin.files["file"].data == b"new"))
        self.assertEqual(r.read(6, 0, 3), b"new")
        p.wait_cache_writes()
        self.assertFalse((self.root / "alias").exists())
        p.proc.stdin.write("invalidate file\n")
        p.proc.stdin.flush()
        self.assertTrue(wait_for(lambda: p.stats()["unresolved_writes"] == "0"))
        self.assertFalse(any(job.startswith("unresolved write ") for job in self.active(p)))
        self.assertEqual(r.read(5, 0, 3), b"new")
        p.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), b"new")

    def test_acknowledged_writes_are_removed_from_recovery_log(self):
        self.start()
        c = self.client
        for _ in range(5):
            self.assertEqual(c.rpc(Twrite, write()), (Rwrite, u32(3)))
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertTrue(wait_for(lambda: not db.execute("SELECT 1 FROM pending_writes").fetchone()))
        self.assertEqual(self.proxy.stats()["unresolved_writes"], "0")

    def test_cache_root_has_one_owner(self):
        self.start()
        other = subprocess.run(["./p9-proxy", "-p", "0", *self.args], timeout=3, capture_output=True)
        self.assertNotEqual(other.returncode, 0)
        self.assertIn(b"lock cache root", other.stderr)
        self.assertEqual(self.client.read(5, 0, 3), b"old")
