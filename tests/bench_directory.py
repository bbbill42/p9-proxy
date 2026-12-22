"""Measure listing and small-file round trips against a latency-injected 9P server."""

import argparse
import itertools
import os
import socket
import sqlite3
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path

from p9_testlib import (
    DEFAULT_LATENCY_MS, MockNode, MockP9Server, P9Client, ProxyProcess, StandaloneLink, Rclunk, Ropen, Rread,
    Rstat, Rwalk, Tclunk, Topen, Tread, Tstat, Twalk, frame, parse_rread, parse_rstat,
    recv_frame, s9, u16, u32, u64,
)


def list_names(client, count, *, parent=1, fill_buffer=False):
    client.walk(parent, 2, [])
    client.open(2)
    names = [entry["name"] for entry in client.readdir(2, count, fill_buffer=fill_buffer)]
    client.rpc(Tclunk, u32(2))
    return names


def measure(label, target, operation):
    before = target.requests.copy()
    start = time.monotonic()
    operation()
    elapsed = time.monotonic() - start
    delta = target.requests - before
    print(f"{label:26} {elapsed:7.3f}s   walk {delta[Twalk]:4}   open {delta[Topen]:4}"
          f"   read {delta[Tread]:4}   stat {delta[Tstat]:4}   clunk {delta[Tclunk]:4}", flush=True)


def fid_rpcs(client, kind, expected, payloads, pipeline):
    """Complete one dependency stage, matching replies to independent fids by tag."""
    if pipeline:
        client.sock.sendall(b"".join(frame(kind, fid, payload) for fid, payload in payloads.items()))
    replies = {}
    for fid, payload in payloads.items():
        if pipeline:
            result, tag, reply = recv_frame(client.sock)
        else:
            tag = fid
            result, reply = client.rpc(kind, payload, tag)
        if result != expected or tag not in payloads or tag in replies:
            raise AssertionError(f"unexpected reply type {result}, tag {tag} for request {kind}")
        if kind == Twalk and reply[:2] != u16(1):
            raise AssertionError(f"short walk for fid {tag}")
        replies[tag] = reply
    return replies


def mount_stats(path, limit, depth):
    # scandir supplies the names. Each worker then issues a normal Linux stat
    # through the existing mount, without changing its cache policy.
    start = time.monotonic()
    with os.scandir(path) as entries:
        names = [entry.path for entry in itertools.islice(entries, limit)]
    enumeration = time.monotonic() - start
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=depth) as pool:
        for _ in pool.map(os.lstat, names):
            pass
    print(f"{path}   {len(names)} entries   enumeration {enumeration:.3f}s"
          f"   lstat ({depth} workers) {time.monotonic() - start:.3f}s")


def mount_listings(path):
    for label, flags in (("first ls", "-1"), ("repeated ls", "-1"),
                         ("ls with attributes", "-ln"), ("repeated ls with attributes", "-ln")):
        start = time.monotonic()
        subprocess.run(["ls", flags, "--color=never", "--", path], stdout=subprocess.DEVNULL, check=True)
        print(f"{path}   {label}   {time.monotonic() - start:.3f}s", flush=True)


def standalone_details(args):
    with tempfile.TemporaryDirectory() as export, tempfile.TemporaryDirectory() as cache:
        folder = Path(export) / "videos"
        folder.mkdir()
        sizes = {f"file{i:05}": i % 251 for i in range(args.files)}
        for name, size in sizes.items():
            child = folder / name
            child.write_bytes(b"x" * size)
            os.utime(child, (1700000000, 1700000000))
        os.utime(folder, (1700000000, 1700000000))
        os.utime(export, (1700000000, 1700000000))
        with ExitStack() as fixture:
            link = None
            for visit in ("first", "after both restart", "after cache expiry"):
                if visit == "after cache expiry":
                    with closing(sqlite3.connect(Path(cache) / ".p9-proxy-meta/index.sqlite")) as db:
                        db.execute("UPDATE metadata SET observed=1")
                        if any(col[1] == "opened" for col in db.execute("PRAGMA table_info(metadata)")):
                            db.execute("UPDATE metadata SET opened=1 WHERE kind=1")
                        db.execute("UPDATE walk_proofs SET observed=1")
                        db.commit()
                with ExitStack() as run:
                    origin = run.enter_context(ProxyProcess(["--standalone", "--root", export], args.proxy))
                    if link is None:
                        link = fixture.enter_context(StandaloneLink(origin.port, args.latency_ms))
                    else:
                        link.origin_port = origin.port
                    options = ["--root", cache, *args.proxy_options, f"127.0.0.1:{link.port}"]
                    proxy = run.enter_context(ProxyProcess(options, args.proxy))
                    client = run.enter_context(closing(P9Client("127.0.0.1", proxy.port)))
                    client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    msize, _ = client.version(args.msize or 8192)
                    client.attach(uname="bill")
                    assert folder.name in list_names(client, msize - 24, fill_buffer=True)
                    client.walk(1, 10, [folder.name])
                    if visit == "first":
                        def unlisted():
                            name = next(iter(sizes))
                            client.walk(10, 3, [name])
                            row = client.stat(3)
                            assert (row["name"], row["length"]) == (name, sizes[name])
                            client.rpc(Tclunk, u32(3))

                        measure("first unlisted file", link, unlisted)
                        measure("repeat unlisted file", link, unlisted)
                    names = []
                    measure(f"{visit} names", link, lambda: names.extend(
                        list_names(client, msize - 24, parent=10, fill_buffer=True)))
                    assert sorted(names) == sorted(sizes)

                    def list_again():
                        assert sorted(list_names(client, msize - 24, parent=10, fill_buffer=True)) == sorted(sizes)

                    def complete(prefix):
                        candidates = list_names(client, msize - 24, parent=10, fill_buffer=True)
                        matches = []
                        for name in candidates:
                            if name.startswith(prefix):
                                client.walk(10, 3, [name])
                                matches.append(client.stat(3)["name"])
                                client.rpc(Tclunk, u32(3))
                        assert sorted(matches) == sorted(name for name in sizes if name.startswith(prefix))

                    measure(f"{visit} repeat ls", link, list_again)
                    measure(f"{visit} completion", link, lambda: complete("file0000"))

                    def details(from_root=False):
                        for name in sorted(names):
                            if from_root:
                                client.walk(1, 3, [folder.name, name])
                            else:
                                client.walk(10, 3, [name])
                            stat = client.stat(3)
                            assert (stat["name"], stat["length"], stat["mtime"]) == (name, sizes[name], 1700000000)
                            client.rpc(Tclunk, u32(3))

                    measure(f"{visit} details", link, details)
                    measure(f"{visit} from root", link, lambda: details(True))
                    if visit == "after cache expiry":
                        (folder / "new-sibling").touch()
                        deadline = time.monotonic() + max(10, 30 * args.latency_ms / 1000)
                        while "new-sibling" not in list_names(client, msize - 24, parent=10, fill_buffer=True):
                            if time.monotonic() >= deadline:
                                raise AssertionError("new sibling not visible after refresh")
                        measure("after sibling added", link, details)


def folder_navigation(args):
    files = {d: MockNode(is_dir=True) for d in ("A", "B")}
    names = [f"file{i:05}" for i in range(args.files)]
    for folder in ("A", "B"):
        files.update({f"{folder}/{name}": folder.encode() for name in names})
    with MockP9Server(files, latency_ms=args.latency_ms) as target:
        with ProxyProcess([*args.proxy_options, f"127.0.0.1:{target.port}"], args.proxy) as proxy:
            with closing(P9Client("127.0.0.1", proxy.port)) as client:
                client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                msize, _ = client.version(args.msize or 8192)
                client.attach()

                def visit(folder, parent):
                    client.walk(1, parent, [folder])
                    assert client.stat(parent)["qid_path"] == target.files[folder].path_id
                    listed = list_names(client, msize - 24, parent=parent, fill_buffer=True)
                    assert sorted(listed) == names
                    for name in listed:
                        client.walk(parent, 3, [name])
                        assert client.stat(3)["qid_path"] == target.files[f"{folder}/{name}"].path_id
                        client.rpc(Tclunk, u32(3))
                    client.rpc(Tclunk, u32(parent))

                measure("enter folder A", target, lambda: visit("A", 10))
                measure("enter folder B", target, lambda: visit("B", 10))
                measure("return to folder A", target, lambda: visit("A", 11))


def directory_tree(args):
    directories = [f"dir{i}" for i in range(min(args.depth, args.files))]
    files = {d: MockNode(is_dir=True) for d in directories}
    children = {d: [] for d in directories}
    for i in range(args.files):
        d = directories[i % len(directories)]
        name = f"file{i:05}"
        children[d].append(name)
        files[f"{d}/{name}"] = b"x"
    with MockP9Server(files, latency_ms=args.latency_ms) as target:
        with ProxyProcess([*args.proxy_options, f"127.0.0.1:{target.port}"], args.proxy) as proxy:
            with closing(P9Client("127.0.0.1", proxy.port)) as client:
                client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                msize, _ = client.version(args.msize or 512)
                count = msize - 24 if args.msize else min(msize - 24, 480)
                client.attach()
                fids = dict(enumerate(directories, 10))

                def scan_tree():
                    fid_rpcs(client, Twalk, Rwalk,
                             {fid: u32(1) + u32(fid) + u16(1) + s9(d) for fid, d in fids.items()}, True)
                    fid_rpcs(client, Topen, Ropen, {fid: u32(fid) + bytes(1) for fid in fids}, True)
                    for fid, d in fids.items():
                        assert [row["name"] for row in client.readdir(fid, count)] == children[d]
                        client.rpc(Tclunk, u32(fid))

                measure(f"directory streams ({len(fids)})", target, scan_tree)


def sqlite_refresh(args):
    files = {f"file{i:05}": b"x" for i in range(args.files)}
    name = next(iter(files))
    with MockP9Server(files, latency_ms=args.latency_ms) as target, tempfile.TemporaryDirectory() as cache:
        options = ["--root", cache, *args.proxy_options, f"127.0.0.1:{target.port}"]
        with ProxyProcess(options, args.proxy) as proxy, closing(P9Client("127.0.0.1", proxy.port)) as client:
            msize, _ = client.version(args.msize or 8192)
            client.attach()
            assert list_names(client, msize - 24, fill_buffer=True) == list(files)
        target.files[name].data = b"updated"
        reads, stats = target.read_count(""), target.stat_count(name)
        with ProxyProcess(options, args.proxy) as proxy, closing(P9Client("127.0.0.1", proxy.port)) as client:
            client.version(msize)
            client.attach()
            client.walk(1, 3, [name])
            start = time.monotonic()
            client.walk(1, 2, [])
            client.open(2)
            opened = time.monotonic()
            rows = list(client.readdir(2, msize - 24, fill_buffer=True))
            shown = time.monotonic()
            assert [row["name"] for row in rows] == list(files)
            deadline = shown + max(10, args.latency_ms / 1000 * (args.files + 10))
            while client.stat(3)["length"] != len(target.files[name].data):
                if time.monotonic() > deadline:
                    raise AssertionError("updated metadata did not become visible")
                time.sleep(0.01)
            print(f"{len(rows)} entries after restart   walk + open {opened - start:.3f}s"
                  f"   listing after open {shown - opened:.3f}s   update visible {time.monotonic() - opened:.3f}s"
                  f"   directory reads {target.read_count('') - reads}   child stats {target.stat_count(name) - stats}",
                  flush=True)


def run(args):
    files = {f"file{i:05}": bytes([i % 256]) * 128 for i in range(args.files)}
    with MockP9Server(files, latency_ms=args.latency_ms) as target, tempfile.TemporaryDirectory() as cache:
        options = ["--root", cache, *args.proxy_options, f"127.0.0.1:{target.port}"]
        timeout = max(5, 2 + 10 * args.latency_ms / 1000)
        with ProxyProcess(options, args.proxy) as proxy, closing(P9Client("127.0.0.1", proxy.port, timeout)) as client:
            client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            msize, _ = client.version(args.msize or 8192)
            client.attach()

            def scan(count, *, fill_buffer=False):
                names = list_names(client, count, fill_buffer=fill_buffer)
                assert sorted(names) == sorted(files)
                return names

            def visit_files(read_contents):
                names = scan(msize - 24, fill_buffer=args.listing_only)
                parallel = args.pipeline_control and not args.listing_only
                depth = args.depth if read_contents or parallel else 1
                for pos in range(0, len(names), depth):
                    group = dict(enumerate(names[pos:pos + depth], 3))
                    if parallel:
                        fid_rpcs(client, Twalk, Rwalk, {
                            fid: u32(1) + u32(fid) + u16(1) + s9(name) for fid, name in group.items()
                        }, True)
                        if read_contents:
                            fid_rpcs(client, Topen, Ropen, {fid: u32(fid) + bytes(1) for fid in group}, True)
                    else:
                        for fid, name in group.items():
                            client.walk(1, fid, [name])
                            if read_contents:
                                client.open(fid)
                    if read_contents:
                        replies = fid_rpcs(client, Tread, Rread, {
                            fid: u32(fid) + u64(0) + u32(min(msize - 24, 4096)) for fid in group
                        }, True)
                        assert all(parse_rread(replies[fid]) == files[name] for fid, name in group.items())
                    else:
                        replies = fid_rpcs(client, Tstat, Rstat, {fid: u32(fid) for fid in group}, parallel)
                        assert all(parse_rstat(replies[fid])["name"] == name for fid, name in group.items())
                    fid_rpcs(client, Tclunk, Rclunk, {fid: u32(fid) for fid in group}, parallel)

            if args.listing_only:
                for label in ("first directory listing", "reopened directory listing"):
                    measure(label, target, lambda: scan(msize - 24, fill_buffer=True))

                def stat_directory():
                    for _ in range(4):
                        assert client.stat(1)["qid_type"] == 0x80

                measure("four directory stats", target, stat_directory)
                # Start the detailed visit with a fresh attachment: preceding
                # name-only scans must not have warmed its directory pages.
                client.rpc(Tclunk, u32(1))
                client.attach()
                measure("first attribute listing", target, lambda: visit_files(False))
                measure("repeated attribute listing", target, lambda: visit_files(False))
                return

            small_count = min(256, msize - 24)
            for label, operation in [(f"directory, {small_count}-byte reads", lambda: scan(small_count)),
                                     ("cold small files", lambda: visit_files(True)),
                                     ("warm small files", lambda: visit_files(True)),
                                     ("detailed listing", lambda: visit_files(False))]:
                measure(label, target, operation)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy", type=Path, default=Path(__file__).resolve().parents[1] / "p9-proxy")
    parser.add_argument("--files", type=int, default=96)
    parser.add_argument("--latency-ms", type=float, default=DEFAULT_LATENCY_MS,
                        help="server-side delay per reply in milliseconds (default: %(default)s)")
    parser.add_argument("--depth", type=int, default=4, help="files, directory streams or mount workers per group")
    parser.add_argument("--msize", type=int, help="mock client's 9P message size in bytes (flat 8192, tree 512 by default)")
    parser.add_argument("--pipeline-control", action="store_true", help="also overlap walks, opens, stats and clunks for different files")
    parser.add_argument("--mount", type=Path, help="time read-only Linux metadata calls on an existing mount instead of the mock")
    workloads = parser.add_mutually_exclusive_group()
    workloads.add_argument("--details-only", action="store_true",
                           help="time serial file attributes separately from names using a latency-injected standalone link")
    workloads.add_argument("--tree-only", action="store_true", help="measure only concurrent directory streams")
    workloads.add_argument("--listing-only", action="store_true",
                           help="measure first and repeated serial directory scans with the Linux buffer-fill pattern")
    workloads.add_argument("--navigation-only", action="store_true",
                           help="visit A, then B, then A on one mock mount, retiring each visit's fids")
    workloads.add_argument("--refresh-only", action="store_true",
                           help="restart with a warm SQLite index and time a listing and its background update")
    parser.add_argument("--metadata-readahead", help="override the proxy's metadata window, e.g. 0 or 1mb")
    parser.add_argument("--no-directory-open-cache", action="store_true",
                        help="require a fresh upstream read-only directory open")
    parser.add_argument("--metadata-depth", type=int, choices=range(1, 65), metavar="1-64",
                        help="override the proxy's simultaneous metadata requests (default: 8)")
    args = parser.parse_args()
    if args.files < 1 or not 1 <= args.depth <= 64 or not 0 <= args.latency_ms <= 1000:
        parser.error("use at least one file, depth 1–64 and latency 0–1000 ms")
    if args.msize is not None and not 256 <= args.msize <= 64 * 1024 * 1024:
        parser.error("use a message size from 256 bytes to 64 MiB")
    if args.mount and (args.navigation_only or args.refresh_only or args.details_only):
        parser.error("navigation, restart and standalone details benchmarks run their own target")
    args.proxy = args.proxy.resolve()
    args.proxy_options = ["--metadata-readahead", args.metadata_readahead] if args.metadata_readahead else []
    if args.no_directory_open_cache:
        args.proxy_options.append("--no-directory-open-cache")
    if args.metadata_depth is not None:
        args.proxy_options.extend(["--metadata-depth", str(args.metadata_depth)])
    if args.mount:
        if args.listing_only:
            mount_listings(args.mount)
        else:
            mount_stats(args.mount, args.files, args.depth)
    elif args.details_only:
        print(f"Local client and proxy   standalone {args.latency_ms:g} ms per reply   {args.files} files", flush=True)
        standalone_details(args)
    elif args.refresh_only:
        print(f"Mock 9P2000 target   {args.latency_ms:g} ms per reply   SQLite metadata refresh", flush=True)
        sqlite_refresh(args)
    elif args.navigation_only:
        print(f"Mock 9P2000 target   {args.latency_ms:g} ms per reply   {args.files} files per folder"
              "   serial folder navigation", flush=True)
        folder_navigation(args)
    else:
        if args.listing_only:
            workload = "serial directory listing"
        else:
            controls = "pipelined" if args.pipeline_control else "serial"
            workload = f"depth {args.depth}   file controls {controls}"
        if args.metadata_depth is not None:
            workload += f"   proxy metadata depth {args.metadata_depth}"
        print(f"Mock 9P2000 target   {args.latency_ms:g} ms per reply   {args.files} files   {workload}", flush=True)
        if not args.tree_only:
            run(args)
        if not args.listing_only:
            directory_tree(args)
