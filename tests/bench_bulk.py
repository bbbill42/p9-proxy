"""Time cache fills and warm sequential reads, counting target requests and stalls."""

import argparse
import hashlib
import random
import socket
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

from p9_testlib import (
    MockNode, MockP9Server, P9Client, ProxyProcess, Rread, StandaloneLink, Tclunk, Tread, Tstat,
    parse_rread, recv_frame, send_frame, u32, u64,
)


@contextmanager
def upstream(args, data):
    if args.standalone is not None:
        with tempfile.TemporaryDirectory() as export:
            (Path(export) / "large").write_bytes(data)
            origin_binary = Path(args.standalone).resolve() if args.standalone else args.proxy
            with ProxyProcess(["--standalone", "--root", export], origin_binary) as origin, \
                 StandaloneLink(origin.port, args.latency_ms) as target:
                yield target
    else:
        node = MockNode(data, version=0 if args.zero_version else 12)
        with MockP9Server({"large": node}, latency_ms=args.latency_ms) as target:
            yield target


def cached_session(args, proxy, data, label):
    """Compare the first open and reopen with a rolling window of client reads."""
    start = time.monotonic()
    with closing(P9Client("127.0.0.1", proxy.port, 30)) as client:
        client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        msize, _ = client.version(args.msize)
        client.attach()
        print(f"{label}   attach {time.monotonic() - start:.3f}s   msize {msize}   depth {args.session_depth}")
        for visit in ("first open", "reopen"):
            before = proxy.stats()
            start = time.monotonic()
            client.walk(1, 2, ["large"])
            iounit = int.from_bytes(client.open(2)[13:17], "little")
            unit = min(msize - 24, iounit or msize - 24)
            opened = time.monotonic()
            first = None
            offset = 0
            pending = {}
            free = list(range(1, args.session_depth + 1))
            while offset < len(data) or pending:
                while free and offset < len(data):
                    tag = free.pop()
                    count = min(unit, len(data) - offset)
                    send_frame(client.sock, Tread, tag, u32(2) + u64(offset) + u32(count))
                    pending[tag] = offset, count
                    offset += count
                kind, tag, payload = recv_frame(client.sock)
                if first is None:
                    first = time.monotonic() - opened
                pos, count = pending.pop(tag)
                assert kind == Rread and parse_rread(payload) == data[pos:pos + count], f"bad read at {pos}"
                free.append(tag)
            elapsed = time.monotonic() - opened
            client.rpc(Tclunk, u32(2))
            after = proxy.stats()

            def delta(key):
                return int(after[key]) - int(before[key])

            local = ""
            if "local_pread_bytes" in after:
                local = (f"   {delta('local_pread_calls')} preads   {delta('local_pread_bytes') / 2**20:.2f} MiB"
                         f" from cache file in {delta('local_pread_us') / 1000:.1f} ms")
            print(f"  {visit:10} walk+open {opened - start:.3f}s   first reply {first * 1000:.2f} ms"
                  f"   {len(data) / 2**20 / elapsed:.1f} MiB/s   {delta('bytes_read_from_server')} upstream bytes"
                  f"   {delta('cached_bytes_read')} cached bytes{local}", flush=True)


def run(args):
    size = args.size
    data = (bytes(range(251)) * (size // 251 + 1))[:size]
    expected = hashlib.sha256(data).digest()
    with upstream(args, data) as target, tempfile.TemporaryDirectory() as root:
        options = ["--root", root, "--stat-expiry", f"{args.expiry}s"]
        if args.data_connections is not None:
            options.extend(["--data-connections", str(args.data_connections)])
        if args.pipeline_depth is not None:
            options.extend(["--pipeline-depth", str(args.pipeline_depth)])
        options.append(f"127.0.0.1:{target.port}")
        with ProxyProcess(options, args.proxy) as proxy, closing(P9Client("127.0.0.1", proxy.port, 30)) as client:
            client.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            msize, _ = client.version(args.msize)
            client.attach()

            def scan(label, prime_listing=False):
                if prime_listing:
                    client.walk(1, 4, [])
                    client.open(4)
                    list(client.readdir(4, msize - 24, fill_buffer=True))
                    client.rpc(Tclunk, u32(4))
                if args.pv:
                    # Linux walks and stats the pathname, then opens a clone.
                    client.walk(1, 3, ["large"])
                    client.stat(3)
                    opening = time.monotonic()
                    client.walk(3, 2, [])
                else:
                    opening = time.monotonic()
                    client.walk(1, 2, ["large"])
                client.open(2)
                opened = time.monotonic()
                if args.pv:
                    client.stat(3)
                    client.stat(3)
                sizes, stats = target.read_sizes.copy(), target.requests[Tstat]
                sockets = target.read_bytes_by_connection.copy()
                before = proxy.stats()
                start = time.monotonic()
                digest = hashlib.sha256()
                offset = 0
                longest = 0
                tail_longest = tail_stalls = 0
                halfway = None
                first = first_mib = None
                while offset < size:
                    t = time.monotonic()
                    block = client.read(2, offset, min(msize - 24, size - offset))
                    delay = time.monotonic() - t
                    longest = max(longest, delay)
                    if halfway is not None:
                        tail_longest = max(tail_longest, delay)
                        tail_stalls += delay > 0.025
                    assert block, f"early EOF at {offset}"
                    if first is None:
                        first = time.monotonic() - opening
                    digest.update(block)
                    offset += len(block)
                    if first_mib is None and offset >= 2**20:
                        first_mib = time.monotonic() - opening
                    if halfway is None and offset >= size // 2:
                        halfway = offset, time.monotonic()
                finished = time.monotonic()
                assert client.read(2, offset, msize - 24) == b""
                elapsed = time.monotonic() - start
                assert digest.digest() == expected
                client.rpc(Tclunk, u32(2))
                if args.pv:
                    client.rpc(Tclunk, u32(3))
                sizes = target.read_sizes - sizes
                sockets = target.read_bytes_by_connection - sockets
                after = proxy.stats()
                local = (int(after["cached_bytes_read"]) - int(before["cached_bytes_read"])) / 2**20
                wire = sum(n * count for n, count in sizes.items()) / 2**20
                pending = int(after.get("cache_write_queue_bytes", 0))
                if pending:
                    proxy.wait_cache_writes()
                published = (Path(root) / "large").is_file()
                tail = ""
                if halfway[0] < size:
                    rate = (size - halfway[0]) / 2**20 / (finished - halfway[1])
                    tail = (f"   second half {rate:.2f} MiB/s"
                            f"   {tail_stalls} pauses >25ms (max {tail_longest * 1000:.1f}ms)")
                startup = f"{'clone' if args.pv else 'walk'}+open {opened - opening:.3f}s   first data {first:.3f}s"
                if first_mib is not None:
                    startup += f"   first MiB {first_mib:.3f}s"
                print(f"{label:24} {size / 2**20 / elapsed:7.1f} MiB/s   {elapsed:.3f}s   {startup}"
                      f"{tail}   max block {longest:.3f}s   upstream reads {sum(sizes.values())}"
                      f"   stats {target.requests[Tstat] - stats}   {wire:.2f} MiB received   {local:.2f} MiB local"
                      f"   largest reply {max(sizes, default=0) / 1024:.1f} KiB"
                      f"   MiB per socket {[round(n / 2**20, 2) for n in sockets.values()]}"
                      f"   queued at completion {pending / 2**20:.2f} MiB   published {published}", flush=True)
                if args.standalone is not None and args.data_connections != 0:
                    assert published, "scan ended without publishing the complete cache file"

            scan("cold fill", prime_listing=args.pv)
            scan("warm reopen")
            scan("second warm reopen")
            client.walk(1, 2, ["large"])
            client.open(2)
            reads, stats = target.requests[Tread], target.requests[Tstat]
            rng = random.Random(9)
            longest = 0
            start = time.monotonic()
            seek_sizes = [min(count, size, msize - 24) for count in (61, 512, 4096)]
            for size_read in seek_sizes * 64:
                offset = rng.randrange(size - size_read + 1)
                t = time.monotonic()
                end = offset + size_read
                while offset < end:
                    block = client.read(2, offset, end - offset)
                    assert block, f"early EOF at {offset}"
                    assert block == data[offset:offset + len(block)]
                    offset += len(block)
                longest = max(longest, time.monotonic() - t)
            print(f"192 warm random seeks       {time.monotonic() - start:.3f}s   max seek {longest:.3f}s"
                  f"   upstream reads {target.requests[Tread] - reads}"
                  f"   stats {target.requests[Tstat] - stats}", flush=True)
            client.rpc(Tclunk, u32(2))
            if args.wait:
                time.sleep(args.wait)
                scan("after idle", prime_listing=True)
            if args.session_depth:
                client.close()
                cached_session(args, proxy, data, "client reconnect")
        if args.session_depth:
            with ProxyProcess(options, args.proxy) as restarted:
                cached_session(args, restarted, data, "proxy restart")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy", type=Path, default=Path(__file__).resolve().parents[1] / "p9-proxy")
    size = parser.add_mutually_exclusive_group()
    size.add_argument("--mib", type=int, default=8)
    size.add_argument("--bytes", type=int, dest="size", help="exact file size for testing unaligned EOF")
    parser.add_argument("--msize", type=int, default=8192)
    parser.add_argument("--pv", action="store_true",
                        help="replay a Linux pv-style clone, open and serial reads after listing the parent")
    parser.add_argument("--data-connections", type=int, help="override the proxy's bulk socket count")
    parser.add_argument("--pipeline-depth", type=int, help="override the number of tags per bulk socket")
    parser.add_argument("--session-depth", type=int, metavar="N",
                        help="also reconnect and restart with N simultaneous client reads of the completed file")
    parser.add_argument("--latency-ms", type=float, default=150)
    parser.add_argument("--expiry", type=int, default=300, help="proxy metadata expiry cap in seconds")
    parser.add_argument("--wait", type=float, default=0, help="seconds to wait before another read after re-listing")
    parser.add_argument("--zero-version", action="store_true", help="have the target return QID version zero")
    parser.add_argument("--standalone", nargs="?", const="", metavar="BINARY",
                        help="delay only the link to a real standalone origin (binary defaults to --proxy)")
    args = parser.parse_args()
    args.proxy = args.proxy.resolve()
    if args.standalone is not None and args.zero_version:
        parser.error("--zero-version requires the mock server")
    if args.session_depth is not None and not 1 <= args.session_depth <= 256:
        parser.error("use a session depth from 1 to 256")
    if args.size is None:
        args.size = args.mib * 2**20
    if not 1 <= args.size <= 2**30 or not 256 <= args.msize <= 64 * 1024 * 1024 or min(args.expiry, args.wait, args.latency_ms) < 0:
        parser.error("use 1 byte to 1 GiB, a message size of 256 bytes to 64 MiB and nonnegative timing values")
    run(args)
