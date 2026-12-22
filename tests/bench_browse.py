"""Time a file manager opening a folder and scanning its immediate children on one 9P mount."""

import argparse
import os
import socket
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from p9_testlib import (
    DEFAULT_LATENCY_MS, NOTAG, P9Client, P9Error, ProxyProcess, Rerror, StandaloneLink,
    Tclunk, Topen, Tread, Tstat, Tversion, Twalk, read_string, recv_frame, send_frame, u32,
)


class BrowseLink(StandaloneLink):
    """Count control traffic, including capability discovery, separately from bulk and scans."""

    def reset_control(self):
        with self._lock:
            self.control = None
            self.calls = Counter()
            self.other = Counter()

    def counts(self):
        with self._lock:
            return self.calls.copy(), self.other.copy()

    def _handle(self, kind, tag, payload, fids):
        with self._lock:
            if kind == Tversion and self.control is None:
                self.control = self.upstream.sock
            calls = self.calls if self.upstream.sock is self.control else self.other
            calls[kind] += 1
        return super()._handle(kind, tag, payload, fids)


class Mount(P9Client):
    """Route out-of-order replies to concurrent callers on the same socket."""

    def __init__(self, port):
        super().__init__("127.0.0.1", port, timeout=30)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.lock = threading.Lock()
        self.pending = {}
        self.error = None
        self.reader = threading.Thread(target=self.receive, daemon=True)
        self.reader.start()

    def receive(self):
        try:
            while True:
                kind, tag, payload = recv_frame(self.sock)
                with self.lock:
                    reply = self.pending.pop(tag)
                reply.set_result((kind, payload))
        except Exception as exc:
            with self.lock:
                self.error = exc
                for reply in self.pending.values():
                    reply.set_exception(exc)

    def rpc(self, message_type, payload=b"", tag=None):
        reply = Future()
        with self.lock:
            if self.error:
                raise self.error
            if tag is None:
                while self.next_tag in self.pending:
                    self.next_tag = (self.next_tag + 1) % NOTAG
                tag = self.next_tag
                self.next_tag = (tag + 1) % NOTAG
            self.pending[tag] = reply
            send_frame(self.sock, message_type, tag, payload)
        kind, body = reply.result(30)
        if kind == Rerror:
            raise P9Error(read_string(body, 0)[0])
        return kind, body

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.reader.join()
        super().close()

    def clunk(self, fid):
        self.rpc(Tclunk, u32(fid))

    def listing(self, parent, fid):
        self.walk(parent, fid, [])
        self.open(fid)
        try:
            return {entry["name"]: entry for entry in self.readdir(fid, self.count, fill_buffer=True)}
        finally:
            self.clunk(fid)


def timings(label, start, listed, children, end):
    def elapsed(when):
        return f"{(when - start)*1000:7.1f} ms" if when is not None else "       n/a"

    return (f"{label:20} names {elapsed(listed)}"
            f"   first child {elapsed(min(children, default=None))}"
            f"   all children {elapsed(max(children, default=None))}"
            f"   total {elapsed(end)}")


def visit(label, client, proxy, target, workers, directories, files, names_only=False,
          missing_per_dir=0, child_details=False):
    before = proxy.stats()
    control, other = target.counts()
    start = time.monotonic()
    client.walk(1, 10, ["library"])
    current = client.stat(10)
    assert current["qid_type"] == 0x80
    rows = client.listing(10, 11)
    listed = time.monotonic()
    assert rows.keys() == directories.keys() | files

    def inspect(item):
        i, name = item
        fid = 100 + 2 * i
        client.walk(10, fid, [name])
        stat = client.stat(fid)
        assert stat["name"] == name and stat["qid_path"] == rows[name]["qid_path"]
        if name in directories:
            children = client.listing(fid, fid + 1)
            assert children.keys() == directories[name]
            for j in range(missing_per_dir):
                try:
                    client.walk(fid, fid + 1, [f".preview-{j}"])
                except P9Error as exc:
                    if str(exc) != "walk failed":
                        raise
                else:
                    raise AssertionError("unexpected preview file")
            if child_details:
                for child, entry in children.items():
                    client.walk(fid, fid + 1, [child])
                    assert client.stat(fid + 1) == entry
                    client.clunk(fid + 1)
        client.clunk(fid)
        return time.monotonic()

    # Queue folders first, independent of the backing filesystem's readdir order.
    names = [] if names_only else sorted(rows, key=lambda name: (name not in directories, name))
    finishes = dict(zip(names, workers.map(inspect, enumerate(names))))
    client.clunk(10)
    end = time.monotonic()
    children = [finishes[name] for name in directories if name in finishes]
    after = proxy.stats()

    def delta(key):
        return int(after.get(key, 0)) - int(before.get(key, 0))

    hits = delta("directory_open_cache_hits")
    details = f"   listing stats {delta('listing_stat_hits')}" if child_details else ""
    if missing_per_dir:
        details += f"   cached misses {delta('negative_walk_hits')}/{len(children) * missing_per_dir}"
    calls, secondary = target.counts()

    def breakdown(delta):
        return "/".join(str(delta[k]) for k in (Twalk, Topen, Tread, Tstat, Tclunk))

    print(timings(label, start, listed, children, end)
          + f"   cached opens {hits}/{len(children)+1}   walk/open/read/stat/clunk"
          + f"   control {breakdown(calls - control)}   other {breakdown(secondary - other)}" + details, flush=True)


def stream_visits(repeat, browse, read):
    """Keep a sequential reader active while issuing the same bursts of metadata requests."""
    ready, stop = threading.Event(), threading.Event()
    offset = 0

    def download():
        nonlocal offset
        while not stop.is_set():
            size = read(offset)
            if not size:
                return True
            offset += size
            if offset >= 4 * 2**20:
                ready.set()
        return False

    with ThreadPoolExecutor(1) as transfer:
        stream = transfer.submit(download)
        stream.add_done_callback(lambda _: ready.set())
        try:
            if not ready.wait(60):
                raise RuntimeError("bulk stream could not reach 4 MiB in 60 s")
            start = offset
            for i in range(repeat):
                if stream.done():
                    stream.result()
                    break
                browse(f"while streaming {i + 1}")
            end = offset
        finally:
            stop.set()
        eof = stream.result()
        print(f"streamed {(end-start)/2**20:.2f} MiB during visits, {offset/2**20:.2f} MiB overall"
              + (" (reached EOF)" if eof else ""))


def run_mount(args):
    """Use the existing mount and its caches, without modifying the tree or following child symlinks."""
    def inspect(entry):
        if stat.S_ISDIR(entry.stat(follow_symlinks=False).st_mode):
            with os.scandir(entry.path) as rows:
                count = sum(1 for _ in rows)
            return time.monotonic(), count

    with ThreadPoolExecutor(args.depth) as workers:
        def browse(label):
            start = time.monotonic()
            args.mount.stat()
            with os.scandir(args.mount) as rows:
                entries = list(rows)
            listed = time.monotonic()
            children = [v for v in workers.map(inspect, entries) if v is not None]
            end = time.monotonic()
            print(timings(label, start, listed, [t for t, _ in children], end)
                  + f"   {len(entries)} entries, {len(children)} folders, {sum(n for _, n in children)} children",
                  flush=True)

        browse("first visit")
        for i in range(args.repeat):
            browse(f"repeat {i + 1}")
        if args.stream_file:
            with args.stream_file.open("rb", buffering=0) as stream:
                stream_visits(args.repeat, browse, lambda _: len(stream.read(128 * 1024)))


def age_index(cache, seconds):
    # Only change timestamps in this benchmark's disposable index. Keep the
    # server, exported files and directory revisions untouched.
    with closing(sqlite3.connect(cache / ".p9-proxy-meta/index.sqlite")) as db:
        cutoff = max(1, int(time.time()) - seconds)
        db.execute("UPDATE metadata SET observed=min(observed,?1), opened=min(opened,?1)", (cutoff,))
        db.execute("UPDATE walk_proofs SET observed=min(observed,?)", (cutoff,))
        db.commit()


def run(args, export, cache):
    library = export / "library"
    library.mkdir()
    files = {f"track-{i:04}" for i in range(args.files)}
    directories = {f"album-{i:03}": {f"child-{j:04}" for j in range(args.children)}
                   for i in range(args.dirs)}
    for name in sorted(files):
        (library / name).touch()
    for name, entries in directories.items():
        (library / name).mkdir()
        for child in entries:
            (library / name / child).touch()
    with (export / "stream").open("wb") as stream:
        stream.truncate(1024**3)
    for path in [*export.rglob("*"), export]:
        os.utime(path, (1700000000, 1700000000))

    env = {}
    if args.cache_delay_ms:
        shim = cache / "slow_cache.so"
        subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("slow_cache.c")),
                        "-o", str(shim)], check=True)
        env = {"LD_PRELOAD": str(shim), "P9_TEST_LOCK_US": str(int(args.cache_delay_ms * 1000))}

    print(f"{args.dirs} folders x {args.children} children, {args.files} files, {args.depth} workers,"
          f" {args.latency_ms:g} ms upstream, {args.cache_delay_ms:g} ms per cache lock", flush=True)
    with ProxyProcess(["--standalone", "--root", export], args.proxy) as origin, \
         BrowseLink(origin.port, args.latency_ms) as target, \
         ThreadPoolExecutor(args.depth) as workers:
        options = ["--root", cache, "--metadata-depth", str(args.metadata_depth), f"127.0.0.1:{target.port}"]
        for restart in (False, True):
            if restart and args.age_seconds:
                age_index(cache, args.age_seconds)
            target.reset_control()
            with patch.dict(os.environ, env), ProxyProcess(options, args.proxy) as proxy, closing(Mount(proxy.port)) as client:
                client.count = client.version(args.msize)[0] - 24
                client.attach(uname="bill")

                def browse(label, names_only=False):
                    visit(label, client, proxy, target, workers, directories, files, names_only,
                          args.missing_per_dir, args.child_details)

                if not restart:
                    if args.names_first:
                        browse("cold names only", names_only=True)
                        if args.age_seconds:
                            age_index(cache, args.age_seconds)
                        browse(f"first details +{args.age_seconds}s")
                    else:
                        browse("cold")
                    for i in range(args.repeat):
                        browse(f"warm {i + 1}")
                    if args.age_seconds and not args.names_first:
                        age_index(cache, args.age_seconds)
                        browse(f"same mount +{args.age_seconds}s")
                        browse("immediate repeat")
                    continue
                if args.age_seconds:
                    browse(f"restart +{args.age_seconds}s")
                else:
                    browse("after restart")
                if args.no_stream:
                    return
                client.walk(1, 50, ["stream"])
                client.open(50)

                def read(offset):
                    data = client.read(50, offset, client.count)
                    assert not any(data)
                    return len(data)

                stream_visits(args.repeat, browse, read)
                client.clunk(50)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mount", type=Path, help="browse this real directory and all immediate subfolders")
    parser.add_argument("--stream-file", type=Path, help="also read this large file sequentially with --mount")
    parser.add_argument("--proxy", type=Path, default=Path(__file__).resolve().parents[1] / "p9-proxy")
    parser.add_argument("--dirs", type=int, default=16)
    parser.add_argument("--files", type=int, default=64)
    parser.add_argument("--children", type=int, default=32)
    parser.add_argument("--child-details", action="store_true", help="walk and stat every child after listing")
    parser.add_argument("--missing-per-dir", type=int, default=0, help="probe this many missing files per subfolder")
    parser.add_argument("--depth", type=int, default=8, help="simultaneous child lookups on the client")
    parser.add_argument("--metadata-depth", type=int, default=8)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--latency-ms", type=float, default=DEFAULT_LATENCY_MS)
    parser.add_argument("--age-seconds", type=int, default=0, help="age the temporary index on the same mount and on restart")
    parser.add_argument("--names-first", action="store_true",
                        help="defer all child lookups until the second visit, after aging the temporary index")
    parser.add_argument("--cache-delay-ms", type=float, default=0, help="add latency to each mirror flock")
    parser.add_argument("--msize", type=int, default=8192)
    parser.add_argument("--no-stream", action="store_true")
    args = parser.parse_args()
    if args.missing_per_dir < 0 or ((args.child_details or args.missing_per_dir) and args.mount):
        parser.error("child detail and missing-name probes need a synthetic run and a nonnegative count")
    if args.age_seconds < 0 or (args.age_seconds and args.mount):
        parser.error("--age-seconds requires a nonnegative age and a synthetic run")
    if args.names_first and args.mount:
        parser.error("--names-first requires a synthetic run")
    if min(args.depth, args.repeat) < 1 or min(args.dirs, args.files, args.children, args.latency_ms, args.cache_delay_ms) < 0:
        parser.error("use positive worker and repeat counts and nonnegative folder counts, file counts and delays")
    if not 1 <= args.metadata_depth <= 64 or not 256 <= args.msize <= 2**32 - 1:
        parser.error("use --metadata-depth 1..64 and --msize 256..4294967295")
    if args.stream_file and (not args.mount or args.no_stream or not args.stream_file.is_file()):
        parser.error("--stream-file needs --mount and a readable regular file, and conflicts with --no-stream")
    if args.mount:
        run_mount(args)
        raise SystemExit
    args.proxy = args.proxy.resolve()
    with tempfile.TemporaryDirectory() as export, tempfile.TemporaryDirectory() as cache:
        run(args, Path(export), Path(cache))
