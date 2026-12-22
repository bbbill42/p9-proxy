"""Check control socket backpressure independently of the cache and bulk workers."""
import select
import socket
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path

from p9_testlib import (
    NOFID, NOTAG, P9Client, ProxyProcess, Rattach, Rclunk, Ropen, Rread, Rversion,
    Rwalk, Rwrite, Tattach, Tclunk, Topen, Tread, Tversion, Twalk, Twrite,
    qid_bytes, recv_frame, s9, send_frame, u16, u32, u64, wait_for,
)


BLOCK = 1024 * 1024


class ControlOutputTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        path = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "client.sock"
        listener = stack.enter_context(socket.socket())
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)
        endpoint = f"127.0.0.1:{listener.getsockname()[1]}"
        self.proxy = stack.enter_context(ProxyProcess(["--data-connections", "0", endpoint], unix=path))
        self.client = stack.enter_context(closing(P9Client(path))).sock
        self.origin = stack.enter_context(listener.accept()[0])
        self.origin.settimeout(3)

        def exchange(kind, reply, tag, body, response):
            send_frame(self.client, kind, tag, body)
            self.assertEqual(recv_frame(self.origin), (kind, tag, body))
            send_frame(self.origin, reply, tag, response)
            self.assertEqual(recv_frame(self.client), (reply, tag, response))

        version = u32(BLOCK + 24) + s9("9P2000")
        exchange(Tversion, Rversion, NOTAG, version, version)
        exchange(Tattach, Rattach, 1, u32(1) + u32(NOFID) + s9("u") + s9(""), qid_bytes(128, 1, 1))
        file = qid_bytes(0, 1, 2)
        exchange(Twalk, Rwalk, 2, u32(1) + u32(2) + u16(1) + s9("file"), u16(1) + file)
        exchange(Topen, Ropen, 3, u32(2) + bytes([2]), file + u32(BLOCK))

    def wait_for_writer(self, direction):
        def sending():
            proc = self.proxy.proc
            proc.stdin.write("list active\n")
            proc.stdin.flush()
            _, count = proc.stdout.readline().split()
            jobs = [proc.stdout.readline().strip() for _ in range(int(count))]
            return any(job.startswith(direction + " send ") for job in jobs)
        self.assertTrue(wait_for(sending))

    def test_reply_passes_a_blocked_upstream_send(self):
        first = u32(2) + u64(0) + u32(1) + b"a"
        send_frame(self.client, Twrite, 4, first)
        self.assertEqual(recv_frame(self.origin), (Twrite, 4, first))
        tags = range(5, 17)

        def payload(tag):
            return u32(2) + u64(1 + (tag - 5) * BLOCK) + u32(BLOCK) + bytes([tag]) * BLOCK

        def pipeline():
            for tag in tags:
                send_frame(self.client, Twrite, tag, payload(tag))

        with ThreadPoolExecutor(1) as worker:
            sender = worker.submit(pipeline)
            # The proxy must bound queued bytes and stop reading the client.
            self.wait_for_writer("upstream")
            self.assertFalse(sender.done())
            send_frame(self.origin, Rwrite, 4, u32(1))
            self.assertTrue(select.select([self.client], [], [], 1)[0])
            self.assertEqual(recv_frame(self.client), (Rwrite, 4, u32(1)))
            for tag in tags:
                self.assertEqual(recv_frame(self.origin), (Twrite, tag, payload(tag)))
            sender.result(timeout=2)

    def queue_read_reply(self):
        request = u32(2) + u64(0) + u32(BLOCK)
        send_frame(self.client, Tread, 4, request)
        self.assertEqual(recv_frame(self.origin), (Tread, 4, request))
        response = u32(BLOCK) + b"x" * BLOCK
        send_frame(self.origin, Rread, 4, response)
        self.wait_for_writer("client")
        return response

    def test_clunk_passes_a_blocked_client_send_and_eof_preserves_replies(self):
        response = self.queue_read_reply()
        send_frame(self.client, Tclunk, 5, u32(2))
        self.assertEqual(recv_frame(self.origin), (Tclunk, 5, u32(2)))
        send_frame(self.origin, Rclunk, 5)
        self.origin.shutdown(socket.SHUT_WR)
        self.assertEqual(recv_frame(self.client), (Rread, 4, response))
        self.assertEqual(recv_frame(self.client), (Rclunk, 5, b""))
        self.assertEqual(self.client.recv(1), b"")

    def test_quit_interrupts_pending_output(self):
        self.queue_read_reply()
        self.proxy.proc.stdin.write("quit\n")
        self.proxy.proc.stdin.flush()
        self.assertEqual(self.proxy.proc.wait(3), 0)
