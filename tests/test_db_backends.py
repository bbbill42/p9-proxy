"""Exercise the same proxy behavior with each selected cache index.

SQLite runs by default. P9_TEST_DB_BACKENDS=mysql,postgres opts in to
creating and dropping a unique disposable database per test. Supply proxy
connection settings via P9_PROXY_DB_* or override individual values with
P9_TEST_MYSQL_* and P9_TEST_POSTGRES_*. The database name is always generated.
P9_TEST_MYSQL and P9_TEST_PSQL may specify the client executable paths.
"""
import hashlib
import os
import secrets
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from unittest.mock import patch

from p9_testlib import (
    MockNode, P9Client, P9Error, ProxyProcess, Rwrite, Tclunk, Twrite, send_frame,
    u32, u64, wait_for,
)
from test_cache_channels import FileServer
from test_write_stalls import LostReply, write


@contextmanager
def server_database(backend):
    settings = {key: os.getenv(f"P9_TEST_{backend.upper()}_{key}", os.getenv(f"P9_PROXY_DB_{key}", ""))
                for key in ("HOST", "PORT", "SOCKET", "USER", "PASSWORD")}
    if os.getenv(f"P9_TEST_{backend.upper()}_HOST"):
        settings["SOCKET"] = ""
    elif settings["SOCKET"]:
        settings["HOST"] = ""
    name = "p9_test_" + secrets.token_hex(12)
    env = os.environ.copy()
    if backend == "postgres":
        cli = [os.getenv("P9_TEST_PSQL", "psql"), "-XAtqw", "-v", "ON_ERROR_STOP=1"]
        env["PGPASSWORD"] = settings["PASSWORD"]
        if settings["SOCKET"]:
            cli += ["--host", settings["SOCKET"]]
    else:
        cli = [os.getenv("P9_TEST_MYSQL", "mysql"), "--no-defaults", "--batch", "--skip-column-names"]
        env["MYSQL_PWD"] = settings["PASSWORD"]
        if settings["SOCKET"]:
            cli += ["--protocol=SOCKET", "--socket", settings["SOCKET"]]
    if settings["HOST"]:
        cli += ["--host", settings["HOST"]]
    if settings["PORT"]:
        cli += ["--port", settings["PORT"]]
    if settings["USER"]:
        cli += ["--username" if backend == "postgres" else "--user", settings["USER"]]

    def query(sql, database=name):
        args = [database] if database else []
        return subprocess.check_output(cli + args, input=sql + ";\n", text=True, env=env, timeout=15).strip()

    # Never use a supplied database name as a CREATE or DROP target. Register
    # cleanup only after creation succeeds, and let all proxies exit first.
    admin = "postgres" if backend == "postgres" else None
    query(f"CREATE DATABASE {name}", admin)
    try:
        settings["NAME"] = name
        with patch.dict(os.environ, {f"P9_PROXY_DB_{key}": val for key, val in settings.items()}):
            yield query
    finally:
        query(f"DROP DATABASE {name}", admin)


class BackendCases:
    contents = b"a\0\xff"
    qpath = (1 << 63) + 42

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.query = (self.sqlite_query if self.backend == "sqlite" else
                      self.stack.enter_context(server_database(self.backend)))

    def sqlite_query(self, sql):
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db, db:
            row = db.execute(sql).fetchone()
            return row[0] if row else None

    def count(self, rows):
        return int(self.query("SELECT COUNT(*) FROM " + rows))

    def start(self, server=FileServer):
        node = MockNode(self.contents, path_id=self.qpath, version=0xfffffffe)
        self.origin = self.stack.enter_context(server({
            "file": node, "alias": node, "zero": MockNode(b"0", path_id=0, version=0),
        }, latency_ms=0))
        self.launch()

    def launch(self, *options, metadata_window="8kb"):
        args = ["--db", self.backend, "--root", str(self.root), "--readahead", "0",
                "--metadata-readahead", metadata_window, *options, f"127.0.0.1:{self.origin.port}"]
        # Even a failed banner check must stop the proxy before dropping its DB.
        self.proxy = self.stack.push(ProxyProcess(args))
        self.proxy.__enter__()
        self.assertEqual(self.proxy.stats()["db_backend"], self.backend)

    def restart(self, *options):
        self.proxy.proc.kill()
        self.proxy.proc.wait(5)
        self.launch(*options)

    def client(self, user="user"):
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", self.proxy.port)))
        client.version()
        client.attach(uname=user, aname="export")
        return client

    def open_file(self, name="file", user="user", mode=0):
        client = self.client(user)
        client.walk(1, 2, [name])
        client.open(2, mode)
        return client

    def invalidate(self):
        before = int(self.proxy.stats()["invalidations"])
        self.proxy.proc.stdin.write("invalidate file\n")
        self.proxy.proc.stdin.flush()
        self.assertTrue(wait_for(lambda: int(self.proxy.stats()["invalidations"]) > before))

    def test_console_coverage_and_rebind(self):
        self.start()
        self.assertEqual(self.open_file().read(2, 0, 3), self.contents)
        self.proxy.wait_cache_writes()
        proc = self.proxy.proc
        digest = hashlib.sha256(self.contents).hexdigest()
        proc.stdin.write(f"rebind 1 {digest} file\nstats file\n")
        proc.stdin.flush()
        self.assertIn("complete ", proc.stdout.readline())
        result = next(row for row in proc.stderr if "rebound " in row or "rebind failed" in row)
        self.assertIn("rebound file", result)

    def test_exclusive_owner_and_backend_pairing(self):
        self.start()
        meta = self.root / ".p9-proxy-meta"
        self.assertEqual((meta / "index.sqlite").exists(), self.backend == "sqlite")
        self.assertEqual((meta / "index.owner").exists(), self.backend != "sqlite")
        if self.backend == "sqlite":
            return
        def reject(root, backend):
            process = subprocess.run(["./p9-proxy", "-p", "0", "--db", backend, "--root", str(root)],
                                     capture_output=True, text=True, timeout=8, cwd=Path(__file__).resolve().parents[1])
            self.assertNotEqual(process.returncode, 0)
            self.assertNotIn("listening on ", process.stderr)
            return process.stderr
        with tempfile.TemporaryDirectory() as other:
            self.assertRegex(reject(other, self.backend), "lock|already in use")
            self.proxy.proc.terminate()
            self.proxy.proc.wait(5)
            self.assertIn("dedicated database", reject(other, self.backend))
        self.assertIn("server database", reject(self.root, "sqlite"))
        self.assertFalse((meta / "index.sqlite").exists())
        self.launch()

    def test_ranges_restart_and_binary_scopes(self):
        self.start()
        c = self.open_file()
        self.assertEqual(c.read(2, 0, 1), self.contents[:1])
        self.proxy.wait_cache_writes()
        self.restart()
        c = self.open_file()
        self.assertEqual(c.read(2, 0, 1), self.contents[:1])
        self.assertEqual(self.origin.read_count("file"), 1)
        self.assertEqual(c.read(2, 1, 2), self.contents[1:])
        self.proxy.wait_cache_writes()
        self.assertEqual((self.root / "file").read_bytes(), self.contents)
        self.restart()
        self.assertEqual(self.open_file().read(2, 0, 3), self.contents)
        self.assertEqual(self.origin.read_count("file"), 2)
        # The user follows several embedded NULs in the scope key.
        self.assertEqual(self.open_file(user="other").read(2, 0, 3), self.contents)
        self.proxy.wait_cache_writes()
        self.assertEqual(self.origin.read_count("file"), 3)
        self.assertEqual(self.count("trees"), 2)
        self.invalidate()
        self.assertEqual(self.count("ranges"), 0)
        self.assertEqual(self.count("block_hashes"), 0)
        self.assertFalse((self.root / "file").exists())

    def test_directory_walk_proofs_and_changed_observation(self):
        self.start()
        c = self.client()
        c.walk(1, 2, [])
        c.open(2)
        listing = {row["name"]: row for row in c.readdir(2, 8000)}
        self.assertEqual(listing["file"]["qid_path"], self.qpath)
        self.assertEqual(listing["zero"]["qid_path"], 0)
        self.assertTrue(wait_for(lambda: self.count("metadata WHERE kind=1") == 1))
        for name in ("file", "zero"):
            before = int(self.proxy.stats()["walk_cache_hits"])
            for _ in range(2):
                c.walk(1, 3, [name])
                self.assertEqual(c.stat(3), listing[name])
                c.rpc(Tclunk, u32(3))
            self.assertEqual(int(self.proxy.stats()["walk_cache_hits"]) - before, 1 if name == "file" else 0)
        self.assertTrue(wait_for(lambda: self.count("walk_proofs") > 0))
        self.assertEqual(self.open_file().read(2, 0, 3), self.contents)
        self.proxy.wait_cache_writes()
        node = self.origin.files["file"]
        node.data, node.version = b"replacement", 7
        self.restart("--stat-expiry", "0")
        c = self.open_file()
        self.assertEqual(c.stat(2)["qid_version"], 7)
        self.assertEqual(c.read(2, 0, 20), node.data)

    def test_unchanged_stat_write_revokes_aliases(self):
        self.start()
        c = self.open_file("alias")
        self.assertEqual(c.read(2, 0, 3), self.contents)
        self.proxy.wait_cache_writes()
        writer = self.open_file(user="other", mode=1)
        self.assertEqual(writer.rpc(Twrite, write()), (Rwrite, u32(3)))
        self.assertTrue(wait_for(lambda: self.count("pending_writes") == 0))
        self.assertFalse((self.root / "alias").exists())
        self.assertEqual(c.read(2, 0, 3), b"new")

    def test_directory_stamp_renews_listing_and_walks(self):
        export = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ("first", "second", "third"):
            (export / name).write_bytes(self.contents)
        self.origin = self.stack.enter_context(ProxyProcess(["--standalone", "--root", str(export)]))
        self.launch(metadata_window="1mb")
        reader = self.client()
        reader.walk(1, 2, [])
        reader.open(2)
        listing = {row["name"]: row for row in reader.readdir(2, 8000)}
        self.assertEqual(len(listing), 3)
        self.assertTrue(wait_for(lambda: self.count("metadata WHERE kind=1") == 1))
        reader.close()
        self.query("UPDATE metadata SET observed=1,opened=1")
        self.query("UPDATE walk_proofs SET observed=1")
        reader = self.client()
        reader.walk(1, 3, ["first"])
        self.assertEqual(reader.stat(3), listing["first"])
        self.assertTrue(wait_for(lambda: int(self.proxy.stats()["metadata_stamp_hits"]) > 0))
        self.assertEqual(self.count("metadata WHERE kind=1 AND checked=1 AND observed>1"), 1)
        self.assertEqual(self.count("walk_proofs WHERE observed>1"), 3)

    def test_failed_write_marker_rolls_back_without_forwarding(self):
        self.start()
        self.assertEqual(self.open_file().read(2, 0, 3), self.contents)
        self.proxy.wait_cache_writes()
        writer = self.open_file(mode=1)
        # Fail the *last* statement in pre-write invalidation, after the
        # transaction has already removed ranges and hashes.
        self.query("ALTER TABLE pending_writes RENAME TO unavailable")
        with self.assertRaisesRegex(P9Error, "cache invalidation failed"):
            writer.rpc(Twrite, write())
        self.assertEqual(self.origin.requests[Twrite], 0)
        self.assertEqual(self.origin.files["file"].data, self.contents)
        self.assertEqual(self.count("ranges"), 1)
        self.assertEqual(self.count("block_hashes"), 1)
        self.query("ALTER TABLE unavailable RENAME TO pending_writes")
        self.assertEqual(writer.rpc(Twrite, write()), (Rwrite, u32(3)))
        self.assertEqual(self.origin.files["file"].data, b"new")

    def test_unresolved_write_survives_restart(self):
        self.start(LostReply)
        self.stack.callback(self.origin.release.set)
        self.assertEqual(self.open_file("alias").read(2, 0, 3), self.contents)
        self.proxy.wait_cache_writes()
        writer = self.open_file(mode=1)
        send_frame(writer.sock, Twrite, 101, write())
        self.assertTrue(self.origin.arrived.wait(3))
        self.restart()
        self.assertEqual(self.proxy.stats()["unresolved_writes"], "1")
        reader = self.open_file("alias")
        self.assertEqual(reader.read(2, 0, 3), self.contents)
        self.origin.release.set()
        self.assertTrue(wait_for(lambda: self.origin.files["file"].data == b"new"))
        self.assertEqual(reader.read(2, 0, 3), b"new")
        self.proxy.wait_cache_writes()
        self.assertFalse((self.root / "alias").exists())
        self.invalidate()
        self.assertEqual(self.proxy.stats()["unresolved_writes"], "0")
        self.assertEqual(self.count("pending_writes"), 0)


class ConfigurationTests(unittest.TestCase):
    def test_invalid_database_settings_fail_before_listening(self):
        with tempfile.TemporaryDirectory() as root:
            for backend, name, port, error in [
                ("unknown", "", "", "--db expects"),
                ("mysql", "", "", "P9_PROXY_DB_NAME"),
                ("postgres", "example", "65536", "P9_PROXY_DB_PORT"),
            ]:
                with self.subTest(backend=backend), patch.dict(os.environ, {
                        "P9_PROXY_DB_NAME": name, "P9_PROXY_DB_PORT": port,
                        "P9_PROXY_DB_SOCKET": "", "P9_PROXY_DB_HOST": "",
                        "P9_PROXY_DB_PASSWORD": "not-a-real-password"}):
                    result = subprocess.run(["./p9-proxy", "-p", "0", "--root", root, "--db", backend],
                                            capture_output=True, text=True, timeout=5,
                                            cwd=Path(__file__).resolve().parents[1])
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                    self.assertNotIn("not-a-real-password", result.stderr)
            self.assertFalse((Path(root) / ".p9-proxy-meta/index.sqlite").exists())


class SQLiteTests(BackendCases, unittest.TestCase):
    backend = "sqlite"


servers = {name.strip() for name in os.getenv("P9_TEST_DB_BACKENDS", "").split(",")}
if servers - {"", "sqlite", "mysql", "postgres"}:
    raise ValueError("P9_TEST_DB_BACKENDS accepts mysql,postgres")

if "mysql" in servers:
    class MySQLTests(BackendCases, unittest.TestCase):
        backend = "mysql"

if "postgres" in servers:
    class PostgresTests(BackendCases, unittest.TestCase):
        backend = "postgres"
