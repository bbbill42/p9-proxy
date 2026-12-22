"""Exercise indexed path, subtree and QID invalidation on populated mirrors."""
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path

from p9_testlib import MockNode, P9Client, ProxyProcess, Rwrite, Twrite, u32, u64, wait_for
from test_cache_channels import FileServer


class IndexInvalidationTests(unittest.TestCase):
    # Include SQL pattern metacharacters and a non-ASCII filename. The upper
    # bound of the descendant range is itself the name of another directory.
    folder = "tracks_β%"
    sibling = folder + "0"
    leaf = folder + "/song"
    alias = "other/link"
    control = sibling + "/song"

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        song = MockNode(data=b"old", path_id=42)
        target = self.stack.enter_context(FileServer({
            self.folder: MockNode(is_dir=True, path_id=10),
            self.sibling: MockNode(is_dir=True, path_id=11),
            "other": MockNode(is_dir=True, path_id=12),
            self.leaf: song, self.alias: song, self.control: MockNode(data=b"keep", path_id=43),
        }, latency_ms=0))
        self.proxy = self.stack.enter_context(ProxyProcess([
            "--root", str(root), "--readahead", "0", f"127.0.0.1:{target.port}"]))
        self.db = self.stack.enter_context(closing(sqlite3.connect(root / ".p9-proxy-meta/index.sqlite")))

    def client(self, user, export):
        c = self.stack.enter_context(closing(P9Client("127.0.0.1", self.proxy.port)))
        c.version()
        c.attach(uname=user, aname=export)
        return c

    def seed(self, user, export, name):
        c = self.client(user, export)
        directory, file = name.split("/")
        c.walk(1, 2, [directory])
        c.open(2)
        self.assertEqual([e["name"] for e in c.readdir(2, 8000)], [file])
        c.walk(1, 3, [directory, file])
        c.open(3)
        self.assertEqual(c.read(3, 0, 4), b"keep" if name == self.control else b"old")
        self.proxy.wait_cache_writes()

    def entries(self, query):
        return sorted((scope.split("\0")[-1], path) for scope, path in self.db.execute(query))

    def check_index(self, retained):
        retained = sorted(retained)
        self.assertEqual(self.entries("SELECT scope,path FROM trees JOIN files ON trees.id=tree WHERE validated>0"),
                         retained)
        for table in ("ranges", "block_hashes"):
            self.assertEqual(self.entries("SELECT scope,path FROM trees JOIN files ON trees.id=tree "
                                          f"JOIN {table} ON files.id=file"), retained)
        self.assertEqual(self.entries("SELECT scope,path FROM metadata WHERE kind=1"),
                         sorted((user, path.split("/")[0]) for user, path in retained))
        for table in ("metadata", "walk_proofs"):
            self.assertEqual(self.entries(f"SELECT scope,path FROM {table} WHERE instr(path,'/')>0"), retained)

    def populate(self, entries):
        for user, path in entries:
            self.seed(user, "independent" if user == "third" else "shared", path)
        self.assertTrue(wait_for(lambda: self.db.execute(
            "SELECT count(*) FROM metadata WHERE kind=1").fetchone()[0] == len(entries)))
        self.check_index(entries)

    def test_write_revokes_alias_parents_across_users_but_preserves_other_exports(self):
        keep = [("second", self.control), ("third", self.leaf)]
        self.populate([("first", self.leaf), ("second", self.alias), *keep])
        writer = self.client("writer", "shared")
        writer.walk(1, 2, [self.folder, "song"])
        writer.open(2, 1)
        self.assertEqual(writer.rpc(Twrite, u32(2) + u64(0) + u32(3) + b"new"), (Rwrite, u32(3)))
        self.check_index(keep)

    def test_manual_subtree_invalidation_follows_aliases_only_in_matching_exports(self):
        keep = [("first", self.control), ("third", self.alias)]
        self.populate([("first", self.leaf), ("second", self.alias), *keep])
        self.proxy.proc.stdin.write(f"invalidate {self.folder}\n")
        self.proxy.proc.stdin.flush()
        self.assertTrue(wait_for(lambda: self.proxy.stats()["invalidations"] == "1"))
        self.check_index(keep)
