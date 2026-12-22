import struct
import time
import unittest
from contextlib import ExitStack, closing

from p9_testlib import (
    MockNode, MockP9Server, P9Client, P9Error, ProxyProcess, Rerror, Rflush,
    Rstat, Rwalk, Tclunk, Tflush, Topen, Tremove, Tstat, Twalk, frame, read_string, recv_frame,
    s9, send_frame, u16, u32,
)
from test_cache_channels import GateServer


class CachedWalkTests(unittest.TestCase):
    def start(self, target, *options):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(target)
        proxy = stack.enter_context(ProxyProcess([*options, f"127.0.0.1:{target.port}"]))
        client = stack.enter_context(closing(P9Client("127.0.0.1", proxy.port)))
        client.version()
        client.attach()
        client.walk(1, 2, [])
        client.open(2)
        list(client.readdir(2, 8000))
        client.rpc(Tclunk, u32(2))
        return client

    def lookup(self, client, name, parent=1):
        client.walk(parent, 3, [name])
        reply = client.rpc(Tstat, u32(3))
        client.rpc(Tclunk, u32(3))
        return reply

    def test_positive_walk_and_clunk_are_local_only_after_origin_success(self):
        for options, extra in [((), 0), (("--no-lookup-cache",), 1)]:
            with self.subTest(options=options):
                target = MockP9Server({"a": b"x", "b": b"y", "zero": MockNode(b"x", version=0)}, latency_ms=0)
                client = self.start(target, "--metadata-readahead", "0", *options)
                first = self.lookup(client, "a")
                walks, clunks = target.requests[Twalk], target.requests[Tclunk]
                self.assertEqual(self.lookup(client, "a"), first)
                self.assertEqual(target.requests[Twalk], walks + extra)
                self.assertEqual(target.requests[Tclunk], clunks + extra)
                self.assertEqual(target.stat_count("a"), 0)
                self.lookup(client, "b")
                self.lookup(client, "zero")
                self.lookup(client, "zero")
                self.assertEqual(target.requests[Twalk], walks + extra + 3)
                client.attach(10, uname="another")
                self.lookup(client, "a", parent=10)
                self.assertEqual(target.stat_count("a"), 1)

    def test_authoritative_search_and_open_errors_are_preserved(self):
        class Restricted(MockP9Server):
            def _handle(self, kind, tag, payload, fids):
                if kind == Twalk and payload.endswith(s9("secret")):
                    return frame(Rerror, tag, s9("search denied"))
                if kind == Topen and fids[int.from_bytes(payload[:4], "little")] == "a":
                    return frame(Rerror, tag, s9("open denied"))
                return super()._handle(kind, tag, payload, fids)

        target = Restricted({"secret": b"x", "a": b"y"}, latency_ms=0)
        client = self.start(target)
        for _ in range(2):
            with self.assertRaisesRegex(P9Error, "search denied"):
                client.walk(1, 3, ["secret"])
        self.lookup(client, "a")
        before = target.requests[Twalk]
        client.walk(1, 3, ["a"])
        self.assertEqual(target.requests[Twalk], before)
        with self.assertRaisesRegex(P9Error, "open denied"):
            client.open(3)
        self.assertEqual(target.requests[Twalk], before + 1)
        client.rpc(Tclunk, u32(3))

    def test_folder_return_reuses_names_only_for_same_attachment_path_and_qids(self):
        target = MockP9Server({"A": MockNode(is_dir=True), "B": MockNode(is_dir=True),
                               "A/file": b"one", "B/file": b"different"}, latency_ms=0)
        client = self.start(target, "--metadata-readahead", "0")

        def visit(dir_id, name):
            client.walk(1, dir_id, [name])
            client.walk(dir_id, 2, [])
            client.open(2)
            list(client.readdir(2, 8000))
            client.rpc(Tclunk, u32(2))
            before = target.requests[Twalk]
            self.assertEqual(self.lookup(client, "file", dir_id), (Rstat, target._stat_payload(name + "/file")))
            upstream = target.requests[Twalk] - before
            client.rpc(Tclunk, u32(dir_id))
            return upstream

        self.assertEqual(visit(10, "A"), 1)
        self.assertEqual(visit(10, "B"), 1)
        self.assertEqual(visit(11, "A"), 0)
        target.files["A"].version = 81
        self.assertEqual(visit(11, "A"), 1)

    def test_remove_cannot_follow_a_replaced_cached_name(self):
        target = MockP9Server({"a": b"old"}, latency_ms=0)
        client = self.start(target)
        self.lookup(client, "a")
        client.walk(1, 3, ["a"])
        target.files["a"] = MockNode(b"replacement", path_id=900)
        clunks = target.requests[Tclunk]
        with self.assertRaisesRegex(P9Error, "stale"):
            client.rpc(Tremove, u32(3))
        self.assertEqual(target.requests[Tremove], 0)
        self.assertEqual(target.requests[Tclunk], clunks + 1)
        self.assertEqual(self.lookup(client, "a"), (Rstat, target._stat_payload("a")))

    def test_retiring_parent_materializes_live_children_first(self):
        target = MockP9Server({"a": b"x", "b": b"y"}, latency_ms=0)
        client = self.start(target)
        client.walk(1, 10, [])
        for name in ("a", "b"):
            self.lookup(client, name, parent=10)
        walks = target.requests[Twalk]
        client.walk(10, 3, ["a"])
        client.walk(10, 4, ["b"])
        self.assertEqual(target.requests[Twalk], walks)
        client.rpc(Tclunk, u32(10))
        self.assertEqual(target.requests[Twalk], walks + 2)
        for fid, name in [(3, "a"), (4, "b")]:
            self.assertEqual(client.stat(fid)["name"], name)
            client.open(fid)
            self.assertEqual(client.read(fid, 0, 1), target.files[name].data)

    def test_queued_open_can_be_flushed_while_fid_is_materializing(self):
        target = GateServer({"a": b"x"}, latency_ms=0)
        target.hold = None
        client = self.start(target)
        self.lookup(client, "a")
        client.walk(1, 3, ["a"])
        opens = target.requests[Topen]
        target.hold = Twalk
        send_frame(client.sock, Topen, 100, u32(3) + bytes(1))
        target.held(1)
        self.assertEqual(client.rpc(Tflush, u16(100))[0], Rflush)
        send_frame(client.sock, Tstat, 100, u32(3))
        self.assertEqual(client.stat(1)["qid_type"], 0x80)
        target.hold = None
        target.release(None)
        self.assertEqual(recv_frame(client.sock), (Rstat, 100, target._stat_payload("a")))
        self.assertEqual(target.requests[Topen], opens)

    def test_cached_walk_is_revalidated_after_expiry(self):
        target = MockP9Server({"a": b"x"}, latency_ms=0)
        client = self.start(target, "--stat-expiry", "1s")
        self.lookup(client, "a")
        before = target.requests[Twalk]
        target.files["a"].version = 77
        time.sleep(1.05)
        self.assertEqual(self.lookup(client, "a"), (Rstat, target._stat_payload("a")))
        self.assertEqual(target.requests[Twalk], before + 1)

    def test_sibling_walks_pipeline_before_demand_and_private_fids_stay_private(self):
        class ProbeGate(GateServer):
            def _handle(self, kind, tag, payload, fids):
                if kind == Twalk and len(payload) > 10:
                    self.walked.append(read_string(payload, 10)[0])
                return super()._handle(kind, tag, payload, fids)

            def _send_response(self, conn, kind, tag, payload, response):
                if kind == Twalk and self.hold == Twalk:
                    newfid = struct.unpack_from("<I", payload, 4)[0]
                    with self.seen:
                        if newfid >= 0xFFFF0000:
                            name = read_string(payload, 10)[0]
                            self.private_ids[name] = newfid
                            self.pending[conn, tag] = name, response
                            self.seen.notify_all()
                        else:
                            conn.sendall(response)
                    return
                super()._send_response(conn, kind, tag, payload, response)

        target = ProbeGate(dict.fromkeys("abcde", b"x"), latency_ms=0)
        target.private_ids = {}
        target.walked = []
        target.hold = None
        client = self.start(target, "--metadata-depth", "2")
        client.walk(1, 0xfffffffe, [])  # a client may use high fid numbers too
        target.hold = Twalk
        self.lookup(client, "a")
        target.held(2)
        self.assertEqual(set(target.private_ids), {"b", "c"})
        private = target.private_ids["b"]
        self.assertNotEqual(private, 0xfffffffe)
        with self.assertRaisesRegex(P9Error, "unknown fid"):
            client.stat(private)
        self.assertEqual(target.stat_count("b"), 0)
        # Cancel a foreground lookup waiting for b, then reuse that tag.
        send_frame(client.sock, Twalk, 105, u32(1) + u32(3) + u16(1) + s9("b"))
        self.assertEqual(client.rpc(Tflush, u16(105))[0], Rflush)
        self.assertEqual(client.rpc(Tstat, u32(1), tag=105)[0], Rstat)
        # A legitimate allocation of the same private number waits for clunk.
        send_frame(client.sock, Twalk, 107, u32(1) + u32(private) + u16(1) + s9("a"))
        target.hold = None
        target.release("b")
        self.assertEqual(recv_frame(client.sock)[:2], (Rwalk, 107))
        self.assertEqual(client.stat(private)["name"], "a")
        target.release("c")
        self.assertEqual(self.lookup(client, "b"), (Rstat, target._stat_payload("b")))
        self.assertEqual(target.walked.count("b"), 1)

    def test_sibling_changed_since_readdir_uses_current_qid_and_stat(self):
        target = MockP9Server({"a": b"x", "b": b"old"}, latency_ms=0)
        client = self.start(target)
        target.files["b"] = MockNode(b"replacement", path_id=900, version=7)
        self.lookup(client, "a")
        self.assertEqual(client.walk(1, 3, ["b"]), u16(1) + target._qid_payload("b"))
        self.assertEqual(client.rpc(Tstat, u32(3)), (Rstat, target._stat_payload("b")))
        self.assertEqual(target.stat_count("b"), 1)
        client.rpc(Tclunk, u32(3))

    def test_denied_speculative_walk_does_not_publish_a_positive_lookup(self):
        class Restricted(MockP9Server):
            denied = 0

            def _handle(self, kind, tag, payload, fids):
                if kind == Twalk and payload.endswith(s9("secret")):
                    self.denied += 1
                    return frame(Rerror, tag, s9("search denied"))
                return super()._handle(kind, tag, payload, fids)

        target = Restricted({"a": b"x", "secret": b"x"}, latency_ms=0)
        client = self.start(target)
        self.lookup(client, "a")
        with self.assertRaisesRegex(P9Error, "search denied"):
            client.walk(1, 3, ["secret"])
        self.assertEqual(target.denied, 2)
