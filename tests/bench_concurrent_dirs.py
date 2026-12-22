"""Measure contention between large directory visits on a latency-injected 9P link."""

import argparse
import os
import queue
import socket
import sqlite3
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, suppress
from pathlib import Path
from typing import NamedTuple

from bench_browse import Mount, age_index
from p9_testlib import (DEFAULT_LATENCY_MS, MockP9Server, ProxyProcess, Tclunk, Topen, Tread, Tstat, Twalk,
                        frame, recv_frame, send_frame, wait_for)


class PipelinedLink(MockP9Server):
    """Delay replies while forwarding new requests independently of outstanding tags."""

    def __init__(self, origin_port, latency_ms):
        super().__init__({}, latency_ms)
        self.origin_port = origin_port

    def counts(self):
        with self._lock:
            return self.requests.copy()

    def _serve_connection(self, client):
        with client, socket.create_connection(("127.0.0.1", self.origin_port)) as origin:
            for sock in (client, origin):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            replies = queue.Queue()

            def receive():
                try:
                    while not self._stop.is_set():
                        reply = recv_frame(origin)
                        replies.put((time.monotonic() + self.reply_delay, frame(*reply)))
                except (EOFError, OSError):
                    pass
                finally:
                    replies.put(None)

            def deliver():
                try:
                    while (item := replies.get()) is not None:
                        due, reply = item
                        if self._stop.wait(max(0, due - time.monotonic())):
                            break
                        client.sendall(reply)
                except OSError:
                    pass
                finally:
                    with suppress(OSError):
                        client.shutdown(socket.SHUT_RDWR)

            receiver = threading.Thread(target=receive)
            writer = threading.Thread(target=deliver)
            receiver.start()
            writer.start()
            try:
                while not self._stop.is_set():
                    kind, tag, payload = recv_frame(client)
                    with self._lock:
                        self.requests[kind] += 1
                    send_frame(origin, kind, tag, payload)
            except (EOFError, OSError):
                pass
            finally:
                with suppress(OSError):
                    origin.shutdown(socket.SHUT_RDWR)
                with suppress(OSError):
                    client.shutdown(socket.SHUT_RDWR)
                receiver.join()
                writer.join()


class Timing(NamedTuple):
    first: float
    eof: float
    done: float


def visit(client, folder, index, names, samples):
    # Each visitor needs an unopened parent for child walks and a separate
    # open fid for the directory stream. Fids also stay distinct on one socket.
    parent = 10 + 3 * index
    listing, child = parent + 1, parent + 2
    start = time.monotonic()
    client.walk(1, parent, [folder])
    client.walk(parent, listing, [])
    client.open(listing)
    first, found = None, set()
    for row in client.readdir(listing, client.count, fill_buffer=True):
        if first is None:
            first = time.monotonic() - start
        name = row["name"]
        assert name not in found, f"duplicate directory entry {folder}/{name}"
        assert row["length"] == index + 1, f"wrong directory returned for {folder}/{name}"
        found.add(name)
        if name in samples:
            client.walk(parent, child, [name])
            actual = client.stat(child)
            assert actual["name"] == name and actual["qid_path"] == row["qid_path"], (folder, row, actual)
            client.clunk(child)
    eof = time.monotonic() - start
    client.clunk(listing)
    client.clunk(parent)
    assert found == names, f"unexpected directory entries in {folder}"
    return Timing(first, eof, time.monotonic() - start)


def measure(clients, folders, names, probes, link, proxy):
    before = proxy.stats()
    upstream = link.counts()
    start = threading.Barrier(len(folders), timeout=10)

    def browse(client, folder):
        index, name = folder
        start.wait()
        return visit(client, name, index, names, probes if index % 2 else ())

    with ThreadPoolExecutor(len(folders)) as visitors:
        timings = list(visitors.map(browse, clients, folders))

    requests = link.counts() - upstream
    after = proxy.stats()
    cached_opens = int(after["directory_open_cache_hits"]) - int(before["directory_open_cache_hits"])
    return timings, cached_opens, requests


def report(label, phase, folders, timings, cached_opens, requests, baseline, num_probes):
    for (index, name), timing in zip(folders, timings):
        workload = f"list + {num_probes} stats" if index % 2 and num_probes else "list"
        key = ("repeat" if phase == "held" else phase), name
        if label == "isolated":
            baseline[key] = timing
        solo = baseline[key]
        print(f"{label:12} {phase:6} {name:9} {workload:17}"
              f" {timing.first * 1000:8.1f} {timing.eof * 1000:8.1f} {timing.done * 1000:8.1f}"
              f" {timing.first / solo.first:9.2f}x {timing.done / solo.done:8.2f}x")
    counts = "/".join(str(requests[kind]) for kind in (Twalk, Topen, Tread, Tstat, Tclunk))
    print(f"  upstream walk/open/read/stat/clunk {counts}   cached directory opens {cached_opens}/{len(folders)}",
          flush=True)


def browse_with_writer_held(args, index, clients, folders, names, probes, link, proxy):
    def active_holder():
        proxy.proc.stdin.write("list active\n")
        proxy.proc.stdin.flush()
        _, count = proxy.proc.stdout.readline().split()
        activities = [proxy.proc.stdout.readline().strip() for _ in range(int(count))]
        return next((job for job in activities if job.startswith("SQLite writer (")), None)

    # SQLite WAL readers can continue while this separate connection holds a
    # write transaction. Wait until a proxy writer reaches the lock before
    # starting the timer and launching the measured directory visits.
    with closing(sqlite3.connect(index, check_same_thread=False)) as db, ThreadPoolExecutor(1) as worker:
        db.execute("BEGIN IMMEDIATE")
        release = None
        try:
            writer = worker.submit(visit, clients[0], "writer", len(folders), names, ())
            holder = None

            def writing():
                nonlocal holder
                holder = active_holder()
                return holder is not None

            if not wait_for(writing, timeout=10):
                if writer.done():
                    writer.result()
                raise RuntimeError("proxy did not report a SQLite writer lock holder")
            print(f"  held writer for {args.wal_hold_ms} ms: {holder}", flush=True)
            release = threading.Timer(args.wal_hold_ms / 1000, db.rollback)
            release.start()
            result = measure(clients, folders, names, probes, link, proxy)
        except BaseException:
            if release:
                release.cancel()
            raise
        finally:
            if release:
                release.join()
            db.rollback()
        writer.result()
    return result


def run_case(args, link, label, folders, names, probes, baseline):
    # Start every case with a fresh proxy and SQLite index, even for the
    # isolated comparison of each individual directory.
    with tempfile.TemporaryDirectory() as cache, ExitStack() as stack:
        proxy = stack.enter_context(ProxyProcess(["--root", cache, f"127.0.0.1:{link.port}"], args.proxy))
        clients = []
        for _ in range(len(folders) if label == "separate" else 1):
            client = stack.enter_context(closing(Mount(proxy.port)))
            client.count = client.version(args.msize)[0] - 24
            client.attach(uname="bill")
            clients.append(client)
        if len(clients) == 1:
            clients *= len(folders)
        index = Path(cache) / ".p9-proxy-meta/index.sqlite"
        phases = ["cold", "repeat"]
        if label == "shared" and args.wal_hold_ms:
            phases.append("held")
        if args.age_seconds:
            phases.append("aged")
        for phase in phases:
            if phase == "repeat":
                # An empty/small listing can publish asynchronously. Allow
                # pending publications to settle before timing the revisit.
                with closing(sqlite3.connect(index)) as db:
                    paths = {name for _, name in folders}
                    wait_for(lambda: paths <= {path for path, in db.execute("SELECT path FROM metadata WHERE kind=1")})
            elif phase == "aged":
                age_index(Path(cache), args.age_seconds)
            if phase == "held":
                result = browse_with_writer_held(args, index, clients, folders, names, probes, link, proxy)
            else:
                result = measure(clients, folders, names, probes, link, proxy)
            timings, cached_opens, requests = result
            report(label, phase, folders, timings, cached_opens, requests, baseline, len(probes))


def run(args, export):
    folders = [(i, f"folder-{i + 1:02}") for i in range(args.directories)]
    files = [f"episode-{i:05} - a representative media filename.mkv" for i in range(args.entries)]
    names, probes = set(files), set(files[:args.stat_samples])
    old_time = (1700000000, 1700000000)
    fixture = folders + ([(len(folders), "writer")] if args.wal_hold_ms else [])
    for i, name in fixture:
        folder = export / name
        folder.mkdir()
        for filename in files:
            path = folder / filename
            with path.open("wb") as created:
                created.truncate(i + 1)
            os.utime(path, old_time)
        os.utime(folder, old_time)
    os.utime(export, old_time)

    print(f"{len(folders)} directories x {len(names)} entries, {args.latency_ms:g} ms upstream per reply,"
          f" client msize {args.msize}; even-numbered folders interleave up to {len(probes)} stats", flush=True)
    print(f"{'mode':12} {'cache':6} {'directory':9} {'workload':17}"
          f" {'first ms':>8} {'EOF ms':>8} {'total ms':>8} {'first/solo':>10} {'total/solo':>9}", flush=True)
    baseline = {}
    with ProxyProcess(["--standalone", "--root", export], args.proxy) as origin, \
         PipelinedLink(origin.port, args.latency_ms) as link:
        for folder in folders:
            run_case(args, link, "isolated", [folder], names, probes, baseline)
        run_case(args, link, "shared", folders, names, probes, baseline)
        run_case(args, link, "separate", folders, names, probes, baseline)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy", type=Path, default=Path(__file__).resolve().parents[1] / "p9-proxy")
    parser.add_argument("--directories", type=int, default=4, help="number of independent directory visits")
    parser.add_argument("--entries", type=int, default=4096, help="files in each directory")
    parser.add_argument("--stat-samples", type=int, default=64, help="attribute lookups to interleave in every other visit")
    parser.add_argument("--latency-ms", type=float, default=DEFAULT_LATENCY_MS, help="upstream delay per reply")
    parser.add_argument("--msize", type=int, default=8192, help="client 9P message size")
    parser.add_argument("--age-seconds", type=int, default=0, help="also repeat after aging the disposable SQLite index")
    parser.add_argument("--wal-hold-ms", type=int, default=0,
                        help="also revisit shared directories while another directory waits on a SQLite writer")
    args = parser.parse_args()
    if not 2 <= args.directories <= 64 or args.entries < 1 or min(args.stat_samples, args.age_seconds) < 0:
        parser.error("use 2–64 directories, at least one entry, and nonnegative stat and age values")
    if not 256 <= args.msize <= 64 * 1024 * 1024 or not 0 <= args.latency_ms <= 1000:
        parser.error("use a message size of 256 bytes to 64 MiB and latency of 0–1000 ms")
    if not 0 <= args.wal_hold_ms <= 2000:
        parser.error("use a SQLite writer hold of 0–2000 ms to stay within the SQLite busy timeout")
    args.proxy = args.proxy.resolve()
    with tempfile.TemporaryDirectory() as export:
        run(args, Path(export))
