import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from p9_testlib import MockNode, MockP9Server, P9Client, ProxyProcess


class ProxyIntegrationTests(unittest.TestCase):
    def test_unix_socket_proxy_and_standalone(self):
        content = b"9P over a Unix socket"
        with tempfile.TemporaryDirectory() as tmp, MockP9Server({"file": content}) as target:
            root = Path(tmp)
            (root / "file").write_bytes(content)
            path = root / "client.sock"
            modes = [
                ["--data-connections", "0", f"127.0.0.1:{target.port}"],
                ["--standalone", "--root", tmp],
            ]
            for args in modes:
                with self.subTest(args=args), ProxyProcess(args, unix=path) as proxy, closing(P9Client(path)) as client:
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o177, 0)
                    client.version()
                    client.attach()
                    client.walk(1, 2, ["file"])
                    self.assertEqual(client.stat(2)["length"], len(content))
                    client.open(2)
                    self.assertEqual(client.read(2, 0, 1024), content)
                    proxy.proc.stdin.write("quit\n")
                    proxy.proc.stdin.flush()
                    self.assertEqual(proxy.proc.wait(3), 0)
                    self.assertEqual(client.sock.recv(1), b"")
                    self.assertFalse(path.exists())

    def test_unix_listener_preserves_existing_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "existing"
            path.write_bytes(b"keep")
            result = subprocess.run(
                ["./p9-proxy", "--unix", str(path), "--standalone", "--root", tmp],
                cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=3,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"bind ", result.stderr)
            self.assertEqual(path.read_bytes(), b"keep")

    def test_transparent_proxy_forwards_basic_read(self):
        content = b"hello through proxy\n"
        with MockP9Server({"hello.txt": content}) as target:
            with ProxyProcess(["--data-connections", "0", f"127.0.0.1:{target.port}"]) as proxy:
                client = P9Client("127.0.0.1", proxy.port)
                try:
                    self.assertEqual(client.version()[1], "9P2000")
                    client.attach(1)
                    client.walk(1, 2, ["hello.txt"])
                    client.open(2)
                    self.assertEqual(client.read(2, 0, 1024), content)
                finally:
                    client.close()

        self.assertEqual(target.connection_count, 1)
        self.assertEqual(target.read_count("hello.txt"), 1)

    def test_read_through_cache_serves_second_read_locally(self):
        content = b"cached contents\n"
        mtime = 1712345678
        node = MockNode(data=content, mtime=mtime, path_id=42)

        with tempfile.TemporaryDirectory(prefix="p9-proxy-cache-") as cache_dir:
            with MockP9Server({"hello.txt": node}) as target:
                args = [
                    "--root",
                    cache_dir,
                    "--readahead",
                    "4kb",
                    f"127.0.0.1:{target.port}",
                ]
                with ProxyProcess(args) as proxy:
                    client = P9Client("127.0.0.1", proxy.port)
                    try:
                        client.version()
                        client.attach(1)
                        client.walk(1, 2, ["hello.txt"])
                        client.open(2)

                        self.assertEqual(client.read(2, 0, len(content)), content)
                        self.assertEqual(target.read_count("hello.txt"), 1)

                        proxy.wait_cache_writes()
                        cache_path = Path(cache_dir) / "hello.txt"
                        self.assertEqual(cache_path.read_bytes(), content)
                        self.assertEqual(int(cache_path.stat().st_mtime), mtime)

                        self.assertEqual(client.read(2, 0, len(content)), content)
                        self.assertEqual(target.read_count("hello.txt"), 1)
                    finally:
                        client.close()

    def test_standalone_reads_local_file(self):
        with tempfile.TemporaryDirectory(prefix="p9-standalone-root-") as root:
            path = Path(root) / "local.txt"
            path.write_bytes(b"standalone bytes\n")
            os.utime(path, (1700000000, 1700000000))

            with ProxyProcess(["--standalone", "--root", root]) as proxy:
                client = P9Client("127.0.0.1", proxy.port)
                try:
                    self.assertEqual(client.version()[1], "9P2000")
                    client.attach(1)
                    client.walk(1, 2, ["local.txt"])
                    stat = client.stat(2)
                    self.assertEqual(stat["name"], "local.txt")
                    self.assertEqual(stat["length"], len(b"standalone bytes\n"))
                    self.assertEqual(stat["mtime"], 1700000000)
                    client.open(2)
                    self.assertEqual(client.read(2, 0, 1024), b"standalone bytes\n")
                finally:
                    client.close()

    @unittest.skipUnless(sys.platform == "linux", "Linux uses O_NOATIME on read descriptors")
    def test_standalone_suppresses_file_atime_by_default(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "file"
            path.write_bytes(b"data")
            old, modified = 1700000000, 1700000001
            for options in ([], ["--atime"]):
                os.utime(path, (old, modified))
                with ProxyProcess(["--standalone", "--root", root, *options]) as proxy:
                    with closing(P9Client("127.0.0.1", proxy.port)) as client:
                        client.version()
                        client.attach()
                        client.walk(1, 2, ["file"])
                        client.open(2)
                        self.assertEqual(client.read(2, 0, 4), b"data")
                atime = path.stat().st_atime
                if not options:
                    self.assertEqual(atime, old)
                elif path.read_bytes() and path.stat().st_atime > old:
                    self.assertGreater(atime, old)


if __name__ == "__main__":
    unittest.main()
