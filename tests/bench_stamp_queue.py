"""Time a foreground stat while a burst of matching directory stamps commits."""

import argparse
import os
import sqlite3
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path

from bench_concurrent_dirs import PipelinedLink
from p9_testlib import DEFAULT_LATENCY_MS, P9Client, ProxyProcess, Tclunk, Tstat, u32, wait_for


FOLDERS = 48
CHILDREN = 12


def seed_index(db, unrelated):
    # Keep unrelated records in the same scope so an index lookup on scope
    # alone has to visit them all. No synthetic wire bytes are served.
    db.execute("INSERT OR IGNORE INTO trees(scope,export_id) SELECT scope,export_id FROM metadata LIMIT 1")
    db.execute("DELETE FROM metadata WHERE path='foreground'")
    db.execute("UPDATE metadata SET observed=1 WHERE kind=1 OR listed=1")
    db.execute("""
        WITH RECURSIVE numbers(i) AS (SELECT 1 WHERE ?1>0 UNION ALL SELECT i+1 FROM numbers WHERE i<?1)
        INSERT INTO metadata(scope,export_id,path,parent,kind,qpath,version,type,observed,modified,
                             writer,eof_count,listed,wire,mode,mtime,size)
        SELECT scope,export_id,printf('other%06d/file%06d',i/10,i),printf('other%06d',i/10),
               0,1000000000+i,1,0,1,1,1,0,1,zeroblob(140),420,1700000000,4096
        FROM numbers,trees""", (unrelated,))
    db.execute("""
        INSERT INTO files(tree,path,qpath,version,type,mode,mtime,size,validated,generation)
        SELECT t.id,m.path,m.qpath,m.version,m.type,m.mode,m.mtime,m.size,1,1
        FROM metadata m JOIN trees t ON m.scope=t.scope WHERE m.kind=0 AND m.listed=1 AND m.type=0""")
    db.commit()


def measure(client, proxy, link, db, fids):
    def foreground():
        row = client.stat(10)
        assert row["name"] == "foreground" and row["length"] == 4
        return time.monotonic()

    # Hold the first commit until the other stamps are back from the server.
    # Exclude this artificial delay from both reported times.
    before = proxy.stats()
    link.reply_delay = DEFAULT_LATENCY_MS / 1000
    db.execute("BEGIN IMMEDIATE")
    try:
        for fid in fids:
            client.walk(fid, 1000 + fid, [])
        checks = int(before["metadata_stamp_checks"]) + FOLDERS
        if not wait_for(lambda: int(proxy.stats()["metadata_stamp_checks"]) >= checks, timeout=4):
            raise RuntimeError("could not collect all stamps within the SQLite busy timeout")
        upstream = link.counts()[Tstat]
    finally:
        db.rollback()
    start = time.monotonic()
    with ThreadPoolExecutor(1) as pool:
        stat = pool.submit(foreground)
        hits = int(before["metadata_stamp_hits"]) + FOLDERS
        if not wait_for(lambda: int(proxy.stats()["metadata_stamp_hits"]) >= hits, timeout=60, interval=0.002):
            raise RuntimeError("directory stamp queue did not drain")
        drained = time.monotonic() - start
        elapsed = stat.result() - start
    assert link.counts()[Tstat] > upstream, "foreground stat was already cached"
    print(f"{FOLDERS} stamps drained in {drained:.3f}s, foreground stat {elapsed:.3f}s")


def run(binary, unrelated):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        export, cache = root / "export", root / "cache"
        export.mkdir()
        (export / "foreground").write_bytes(b"live")
        fids = range(100, 100 + FOLDERS)
        for fid in fids:
            folder = export / f"show{fid}"
            folder.mkdir()
            for i in range(CHILDREN):
                (folder / f"episode-{i}.mkv").touch()
        for path in export.rglob("*"):
            os.utime(path, (1700000000, 1700000000))

        origin = stack.enter_context(ProxyProcess(["--standalone", "--root", export], binary))
        link = stack.enter_context(PipelinedLink(origin.port, 0))
        proxy = stack.enter_context(ProxyProcess(["--root", cache, "--no-directory-open-cache",
                                                  "--metadata-depth", "8", f"127.0.0.1:{link.port}"], binary))
        client = stack.enter_context(closing(P9Client("127.0.0.1", proxy.port, timeout=60)))
        client.version(8192)
        client.attach(uname="bill")
        client.walk(1, 10, [])
        client.walk(10, 10, ["foreground"])
        for fid in fids:
            client.walk(1, fid, [f"show{fid}"])
            client.stat(fid)
            client.walk(fid, 3, [])
            client.open(3)
            rows = list(client.readdir(3, 8168, fill_buffer=True))
            assert len(rows) == CHILDREN
            client.rpc(Tclunk, u32(3))

        db = stack.enter_context(closing(sqlite3.connect(cache / ".p9-proxy-meta/index.sqlite")))
        query = "SELECT count(*) FROM metadata WHERE kind=1 AND checked=1 AND path LIKE 'show%'"
        if not wait_for(lambda: db.execute(query).fetchone()[0] == FOLDERS, timeout=10):
            raise RuntimeError("failed to seed checked directory listings")
        seed_index(db, unrelated)
        print(f"{unrelated} unrelated files, {DEFAULT_LATENCY_MS} ms upstream per reply", flush=True)
        measure(client, proxy, link, db, fids)
        renewed = db.execute("SELECT count(*) FROM files WHERE validated>1 AND path LIKE 'show%'").fetchone()
        untouched = db.execute("""
            SELECT count(*) FROM files f JOIN trees t ON f.tree=t.id
            JOIN metadata m ON m.scope=t.scope AND m.path=f.path AND m.kind=0
            WHERE f.path LIKE 'other%' AND f.validated=1 AND m.observed=1""").fetchone()
        assert renewed == (FOLDERS * CHILDREN,), renewed
        assert untouched == (unrelated,), untouched


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy", type=Path, default=Path(__file__).resolve().parents[1] / "p9-proxy")
    parser.add_argument("--unrelated", type=int, default=100000, help="extra indexed files in the same scope")
    args = parser.parse_args()
    if args.unrelated < 0:
        parser.error("--unrelated must be nonnegative")
    run(args.proxy.resolve(), args.unrelated)
