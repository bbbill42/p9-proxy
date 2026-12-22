import os
import queue
import re
import socket
import struct
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


Tversion = 100
Rversion = 101
Tauth = 102
Tattach = 104
Rattach = 105
Rerror = 107
Tflush = 108
Rflush = 109
Twalk = 110
Rwalk = 111
Topen = 112
Ropen = 113
Tread = 116
Rread = 117
Twrite = 118
Rwrite = 119
Tclunk = 120
Rclunk = 121
Tremove = 122
Tstat = 124
Rstat = 125
Twstat = 126

DMDIR = 0x80000000
QTDIR = 0x80
NOTAG = 0xFFFF
DEFAULT_LATENCY_MS = 150
NOFID = 0xFFFFFFFF


class P9Error(AssertionError):
    pass


def u16(value):
    return struct.pack("<H", value)


def u32(value):
    return struct.pack("<I", value)


def u64(value):
    return struct.pack("<Q", value)


def s9(value):
    data = value.encode()
    return u16(len(data)) + data


def read_string(data, offset):
    length = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    value = data[offset:offset + length].decode()
    return value, offset + length


def qid_bytes(qid_type, version, path):
    return struct.pack("<BIQ", qid_type, version, path)


def frame(message_type, tag, payload=b""):
    return struct.pack("<IBH", 7 + len(payload), message_type, tag) + payload


def recvall(sock, count):
    out = b""
    while len(out) < count:
        chunk = sock.recv(count - len(out))
        if not chunk:
            raise EOFError("socket closed")
        out += chunk
    return out


def recv_frame(sock):
    size = struct.unpack("<I", recvall(sock, 4))[0]
    rest = recvall(sock, size - 4)
    return rest[0], struct.unpack("<H", rest[1:3])[0], rest[3:]


def send_frame(sock, message_type, tag, payload=b""):
    sock.sendall(frame(message_type, tag, payload))


def stat_wire(name, qid_type, qid_version, qid_path, mode, mtime, length):
    body = (
        u16(0)
        + u32(0)
        + qid_bytes(qid_type, qid_version, qid_path)
        + u32(mode)
        + u32(mtime)
        + u32(mtime)
        + u64(length)
        + s9(name)
        + s9("uid")
        + s9("gid")
        + s9("")
    )
    return u16(len(body)) + body


def parse_rread(payload):
    count = struct.unpack_from("<I", payload, 0)[0]
    return payload[4:4 + count]


def parse_rstat(payload):
    stat_len = struct.unpack_from("<H", payload, 0)[0]
    stat = payload[2:2 + stat_len]
    offset = 2
    offset += 2  # type
    offset += 4  # dev
    qid_type = stat[offset]
    qid_version = struct.unpack_from("<I", stat, offset + 1)[0]
    qid_path = struct.unpack_from("<Q", stat, offset + 5)[0]
    offset += 13
    mode = struct.unpack_from("<I", stat, offset)[0]
    offset += 4
    atime = struct.unpack_from("<I", stat, offset)[0]
    offset += 4
    mtime = struct.unpack_from("<I", stat, offset)[0]
    offset += 4
    length = struct.unpack_from("<Q", stat, offset)[0]
    offset += 8
    name, offset = read_string(stat, offset)
    return {
        "qid_type": qid_type,
        "qid_version": qid_version,
        "qid_path": qid_path,
        "mode": mode,
        "atime": atime,
        "mtime": mtime,
        "length": length,
        "name": name,
    }


class P9Client:
    def __init__(self, host, port=None, timeout=5.0):
        if port is None:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout)
            try:
                self.sock.connect(os.fspath(host))
            except OSError:
                self.sock.close()
                raise
        else:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.next_tag = 1

    def close(self):
        self.sock.close()

    def rpc(self, message_type, payload=b"", tag=None):
        if tag is None:
            tag = self.next_tag
            self.next_tag = (tag + 1) % NOTAG
        send_frame(self.sock, message_type, tag, payload)
        rtype, rtag, rpayload = recv_frame(self.sock)
        if rtag != tag:
            raise P9Error(f"expected tag {tag}, got {rtag}")
        if rtype == Rerror:
            error, _ = read_string(rpayload, 0)
            raise P9Error(f"Rerror: {error}")
        return rtype, rpayload

    def version(self, msize=8192, version="9P2000"):
        rtype, payload = self.rpc(
            Tversion,
            u32(msize) + s9(version),
            tag=NOTAG,
        )
        if rtype != Rversion:
            raise P9Error(f"expected Rversion, got {rtype}")
        negotiated = struct.unpack_from("<I", payload, 0)[0]
        name, _ = read_string(payload, 4)
        return negotiated, name

    def attach(self, fid=1, uname="u", aname=""):
        rtype, payload = self.rpc(
            Tattach,
            u32(fid) + u32(NOFID) + s9(uname) + s9(aname),
        )
        if rtype != Rattach:
            raise P9Error(f"expected Rattach, got {rtype}")
        return payload

    def walk(self, fid, newfid, names):
        payload = u32(fid) + u32(newfid) + u16(len(names))
        for name in names:
            payload += s9(name)
        rtype, rpayload = self.rpc(Twalk, payload)
        if rtype != Rwalk:
            raise P9Error(f"expected Rwalk, got {rtype}")
        walked = struct.unpack_from("<H", rpayload, 0)[0]
        if walked != len(names):
            raise P9Error(f"walked {walked}, expected {len(names)}")
        return rpayload

    def open(self, fid, mode=0):
        rtype, payload = self.rpc(Topen, u32(fid) + struct.pack("B", mode))
        if rtype != Ropen:
            raise P9Error(f"expected Ropen, got {rtype}")
        return payload

    def read(self, fid, offset, count):
        rtype, payload = self.rpc(Tread, u32(fid) + u64(offset) + u32(count))
        if rtype != Rread:
            raise P9Error(f"expected Rread, got {rtype}")
        return parse_rread(payload)

    def readdir(self, fid, count, *, fill_buffer=False):
        offset = 0
        while page := self.read(fid, offset, count):
            if fill_buffer:
                # Linux v9fs fills its directory buffer across short Treads.
                # After emitting these entries it starts another full buffer.
                buffer = bytearray(page)
                while len(buffer) < count:
                    tail = self.read(fid, offset + len(buffer), count - len(buffer))
                    if not tail:
                        break
                    buffer.extend(tail)
                page = buffer
            offset += len(page)
            pos = 0
            while pos < len(page):
                size = 2 + struct.unpack_from("<H", page, pos)[0]
                if size > len(page) - pos:
                    raise P9Error("partial directory entry")
                yield parse_rstat(u16(size) + page[pos:pos + size])
                pos += size

    def stat(self, fid):
        rtype, payload = self.rpc(Tstat, u32(fid))
        if rtype != Rstat:
            raise P9Error(f"expected Rstat, got {rtype}")
        return parse_rstat(payload)


class ProxyProcess:
    def __init__(self, args, binary="./p9-proxy", unix=None):
        self.args = args
        self.binary = binary
        self.proc = None
        self.port = None
        self.unix = unix
        self.stderr_lines = []

    def __enter__(self):
        root = Path(__file__).resolve().parents[1]
        self.proc = subprocess.Popen(
            [self.binary, *(["-p", "0"] if self.unix is None else ["--unix", os.fspath(self.unix)])] + self.args,
            cwd=root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stderr.readline()
        if not line:
            raise RuntimeError("proxy exited before printing listen address")
        self.stderr_lines.append(line.rstrip())
        if self.unix is not None:
            if not line.startswith(f"listening on unix:{self.unix} "):
                raise RuntimeError(f"could not parse proxy socket from: {line!r}")
            return self
        match = re.search(r":(\d+)(?:\s|$)", line)
        if not match:
            raise RuntimeError(f"could not parse proxy port from: {line!r}")
        self.port = int(match.group(1))
        return self

    def stats(self):
        self.proc.stdin.write("stats\n")
        self.proc.stdin.flush()
        counters = {}
        for line in self.proc.stdout:
            name, value = line.rstrip().split(maxsplit=1)
            if name == "cache_root":
                return counters
            counters[name] = value
        raise RuntimeError("proxy exited while reporting stats")

    def wait_cache_writes(self):
        if not wait_for(lambda: self.stats()["cache_write_queue_bytes"] == "0", timeout=5):
            raise AssertionError("cache writes did not drain")

    def __exit__(self, exc_type, exc, tb):
        if self.proc is None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None:
                stream.close()


@dataclass
class MockNode:
    data: bytes = b""
    is_dir: bool = False
    mtime: int = 1700000000
    path_id: int = 1
    version: int | None = None

    @property
    def qid_version(self):
        return self.mtime if self.version is None else self.version


class MockP9Server:
    def __init__(self, files, latency_ms=DEFAULT_LATENCY_MS, max_msize=1024 * 1024):
        self.reply_delay = latency_ms / 1000
        self.max_msize = max_msize
        self.requests = Counter()
        self.read_sizes = Counter()
        self.read_bytes_by_connection = Counter()
        self.files = {"": MockNode(is_dir=True, path_id=1)}
        next_id = 2
        for path, value in files.items():
            if isinstance(value, MockNode):
                node = value
            else:
                node = MockNode(data=value, path_id=next_id)
            if node.path_id == 1:
                node.path_id = next_id
            self.files[path] = node
            next_id = max(next_id + 1, node.path_id + 1)

        self.read_counts = {path: 0 for path in self.files}
        self.stat_counts = {path: 0 for path in self.files}
        self.connection_count = 0
        self._lock = threading.Lock()
        self._threads = []
        self._stop = threading.Event()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen()
        self.port = self._listener.getsockname()[1]

    def __enter__(self):
        self._accept_thread = threading.Thread(target=self._accept_loop)
        self._accept_thread.daemon = True
        self._accept_thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._stop.set()
        try:
            self._listener.shutdown(socket.SHUT_RDWR)
            self._listener.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2)
        for thread in self._threads:
            thread.join(timeout=2)

    def read_count(self, path):
        with self._lock:
            return self.read_counts.get(path, 0)

    def stat_count(self, path):
        with self._lock:
            return self.stat_counts.get(path, 0)

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                self.connection_count += 1
            thread = threading.Thread(target=self._serve_connection, args=(conn,))
            thread.daemon = True
            thread.start()
            self._threads.append(thread)

    def _serve_connection(self, conn):
        fids = {}
        with conn:
            replies = queue.Queue()
            writer = None
            if self.reply_delay:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                writer = threading.Thread(target=self._delayed_replies, args=(conn, replies))
                writer.start()
            try:
                while not self._stop.is_set():
                    kind, tag, payload = recv_frame(conn)
                    with self._lock:
                        self.requests[kind] += 1
                    try:
                        response = self._handle(kind, tag, payload, fids)
                    except Exception as exc:
                        response = frame(Rerror, tag, s9(str(exc)))
                    args = (kind, tag, payload, response)
                    if writer:
                        replies.put((time.monotonic() + self.reply_delay, args))
                    else:
                        self._send_response(conn, *args)
            except (EOFError, OSError):
                pass
            finally:
                if writer:
                    replies.put(None)
                    writer.join()

    def _delayed_replies(self, conn, replies):
        # Each reply has its own due time. A burst pays one RTT while the
        # reader remains free to accept more requests on the same connection.
        try:
            while (item := replies.get()) is not None:
                due, args = item
                if self._stop.wait(max(0, due - time.monotonic())):
                    return
                self._send_response(conn, *args)
        except OSError:
            pass

    def _send_response(self, conn, message_type, tag, payload, response):
        conn.sendall(response)
        if message_type == Tread and response[4] == Rread:
            size, = struct.unpack_from("<I", response, 7)
            with self._lock:
                self.read_sizes[size] += 1
                self.read_bytes_by_connection[conn] += size

    def _handle(self, message_type, tag, payload, fids):
        if message_type == Tversion:
            msize = min(self.max_msize, struct.unpack_from("<I", payload, 0)[0])
            version, _ = read_string(payload, 4)
            fids.clear()
            fids["msize"] = msize
            return frame(Rversion, tag, u32(msize) + s9(version))
        if message_type == Tauth:
            return frame(Rerror, tag, s9("auth not required"))
        if message_type == Tattach:
            fid = struct.unpack_from("<I", payload, 0)[0]
            fids[fid] = ""
            return frame(Rattach, tag, self._qid_payload(""))
        if message_type == Twalk:
            fid, newfid = struct.unpack_from("<II", payload, 0)
            offset = 8
            count = struct.unpack_from("<H", payload, offset)[0]
            offset += 2
            path = fids[fid]
            qids = []
            for _ in range(count):
                name, offset = read_string(payload, offset)
                path = name if path == "" else path + "/" + name
                if path not in self.files:
                    break
                qids.append(self._qid_payload(path))
            if len(qids) == count:
                fids[newfid] = path
            return frame(Rwalk, tag, u16(len(qids)) + b"".join(qids))
        if message_type == Topen:
            fid = struct.unpack_from("<I", payload, 0)[0]
            path = fids[fid]
            if self.files[path].is_dir:
                prefix = path + "/" if path else ""
                rows = [self._stat_payload(child)[2:] for child in self.files
                        if child.startswith(prefix) and child != path and "/" not in child[len(prefix):]]
                fids["dir", fid] = rows, 0, 0
            return frame(Ropen, tag, self._qid_payload(path) + u32(0))
        if message_type == Tread:
            fid = struct.unpack_from("<I", payload, 0)[0]
            offset = struct.unpack_from("<Q", payload, 4)[0]
            count = min(struct.unpack_from("<I", payload, 12)[0], fids["msize"] - 11)
            path = fids[fid]
            node = self.files[path]
            with self._lock:
                self.read_counts[path] = self.read_counts.get(path, 0) + 1
            if node.is_dir:
                rows, index, previous = fids["dir", fid]
                if offset == 0:
                    index = 0
                elif offset != previous:
                    raise ValueError("bad directory offset")
                data = bytearray()
                while index < len(rows) and len(data) + len(rows[index]) <= count:
                    data.extend(rows[index])
                    index += 1
                fids["dir", fid] = rows, index, offset + len(data)
                return frame(Rread, tag, u32(len(data)) + data)
            data = node.data[offset:offset + count]
            return frame(Rread, tag, u32(len(data)) + data)
        if message_type == Tstat:
            fid = struct.unpack_from("<I", payload, 0)[0]
            path = fids[fid]
            with self._lock:
                self.stat_counts[path] = self.stat_counts.get(path, 0) + 1
            return frame(Rstat, tag, self._stat_payload(path))
        if message_type == Tclunk:
            fid = struct.unpack_from("<I", payload, 0)[0]
            fids.pop(fid, None)
            fids.pop(("dir", fid), None)
            return frame(Rclunk, tag)
        if message_type == Tflush:
            return frame(Rflush, tag)
        return frame(Rerror, tag, s9("unsupported request"))

    def _qid_payload(self, path):
        node = self.files[path]
        qid_type = QTDIR if node.is_dir else 0
        return qid_bytes(qid_type, node.qid_version, node.path_id)

    def _stat_payload(self, path):
        node = self.files[path]
        name = os.path.basename(path)
        qid_type = QTDIR if node.is_dir else 0
        mode = (DMDIR | 0o755) if node.is_dir else 0o644
        stat = stat_wire(
            name,
            qid_type,
            node.qid_version,
            node.path_id,
            mode,
            node.mtime,
            0 if node.is_dir else len(node.data),
        )
        return u16(len(stat)) + stat


class StandaloneLink(MockP9Server):
    """Count requests and delay replies only on the proxy-to-standalone link."""

    def __init__(self, port, latency_ms=DEFAULT_LATENCY_MS):
        super().__init__({}, latency_ms)
        self.origin_port = port
        self.upstream = threading.local()
        self.opens_by_qid = Counter()

    def _serve_connection(self, conn):
        with socket.create_connection(("127.0.0.1", self.origin_port)) as origin:
            origin.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.upstream.sock = origin
            super()._serve_connection(conn)

    def _handle(self, message_type, tag, payload, fids):
        send_frame(self.upstream.sock, message_type, tag, payload)
        kind, reply_tag, reply = recv_frame(self.upstream.sock)
        if kind == Ropen:
            qid_path, = struct.unpack_from("<Q", reply, 5)
            with self._lock:
                self.opens_by_qid[qid_path] += 1
        return frame(kind, reply_tag, reply)


def wait_for(predicate, timeout=2.0, interval=0.01):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()
