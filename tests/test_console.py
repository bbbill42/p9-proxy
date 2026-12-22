"""Runtime console tests, including an actual Readline terminal."""
import os
import pty
import re
import select
import shlex
import sqlite3
import subprocess
import tempfile
import termios
import time
import unittest
from contextlib import ExitStack, closing
from pathlib import Path

from p9_testlib import (
    MockNode, MockP9Server, P9Client, ProxyProcess, Tread, Tstat, parse_rread, recv_frame,
    send_frame, u32, u64, wait_for,
)
from test_cache_channels import GateServer, ReadaheadGate
from test_import import ImportLink, MIB


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.buffer = b""

    def expect(self, needle, timeout=4):
        deadline = time.monotonic() + timeout
        while needle not in self.buffer:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.out], [], [], left)[0]:
                self.fail(f"waiting for {needle!r}, saw {self.buffer[-500:]!r}")
            data = os.read(self.out, 8192)
            self.assertTrue(data, "proxy closed console")
            self.buffer += data
        line, _, self.buffer = self.buffer.partition(needle)
        return line + needle

    def command(self, line):
        os.write(self.input, line.encode() + b"\n")

    def active(self):
        self.command("list active")
        header = self.expect(b"\n")
        self.assertRegex(header, rb"^active \d+\n$")
        return [self.expect(b"\n").decode() for _ in range(int(header.split()[1]))]

    def start(self, target, *options, tty=False):
        args = ["--root", str(self.root), *options, f"127.0.0.1:{target.port}"]
        if not tty:
            proxy = self.stack.enter_context(ProxyProcess(args))
            self.proc = proxy.proc
            self.input, self.out = proxy.proc.stdin.fileno(), proxy.proc.stdout.fileno()
            return proxy.port

        master, slave = pty.openpty()
        self.stack.callback(os.close, master)
        self.stack.callback(os.close, slave)
        termios.tcsetwinsize(slave, (40, 180))
        self.input = self.out = master
        proc = self.stack.enter_context(subprocess.Popen(
            ["./p9-proxy", "-p", "0", *args], cwd=Path(__file__).resolve().parents[1],
            stdin=slave, stdout=slave, stderr=slave,
            env=dict(os.environ, INPUTRC="/dev/null", TERM="xterm"),
        ))
        self.stack.callback(proc.terminate)
        self.proc = proc
        self.slave = slave
        banner = self.expect(b"> ")
        return int(re.search(rb":(\d+)", banner).group(1))

    def reader(self, port, names=None):
        client = self.stack.enter_context(closing(P9Client("127.0.0.1", port)))
        client.version()
        client.attach()
        if names is not None:
            client.walk(1, 2, names)
            client.open(2)
        return client

    def test_quit_from_terminal_disconnects_clients_and_restores_echo(self):
        target = self.stack.enter_context(MockP9Server({}, latency_ms=0))
        reader = self.reader(self.start(target, tty=True))
        self.command("quit now")
        self.expect(b"usage: quit")
        reader.stat(1)
        os.write(self.input, b"qu\t\r")
        self.assertEqual(self.proc.wait(3), 0)
        self.assertTrue(termios.tcgetattr(self.slave)[3] & termios.ECHO)
        self.assertEqual(reader.sock.recv(1), b"")

    def test_quit_interrupts_a_blocked_transfer_and_ignores_later_commands(self):
        target = self.stack.enter_context(GateServer({"file": b"sample"}, latency_ms=0))
        reader = self.reader(self.start(target, "-m"), ["file"])
        send_frame(reader.sock, Tread, 99, u32(2) + u64(0) + u32(3))
        target.held(1)
        self.command("quit\nstats")
        self.assertEqual(self.proc.wait(3), 0)
        self.assertNotIn("cache_root ", self.proc.stdout.read())
        self.assertEqual(reader.sock.recv(1), b"")

    def test_quit_standalone_with_open_client(self):
        server = self.stack.enter_context(ProxyProcess(["--standalone", "--root", self.root]))
        reader = self.reader(server.port)
        server.proc.stdin.write("quit\n")
        server.proc.stdin.flush()
        self.assertEqual(server.proc.wait(3), 0)
        self.assertEqual(reader.sock.recv(1), b"")

    def test_prompt_history_completion_and_editing_during_monitor(self):
        folder = "Star Trek (2022)"
        leaf = "Tomorrow's Enterprise.mkv"
        path = f"{folder}/{leaf}"
        target = self.stack.enter_context(MockP9Server(
            {folder: MockNode(is_dir=True), path: b"hello"}, latency_ms=0))
        port = self.start(target, tty=True)
        os.write(self.input, b"l\tac\t\r")
        self.expect(b"active 0\r\n")
        self.expect(b"> ")
        os.write(self.input, b"\x1b[A\r")
        self.expect(b"active 0\r\n")
        self.expect(b"> ")
        reader = self.reader(port, [folder, leaf])
        self.assertEqual(reader.read(2, 0, 5), b"hello")
        self.assertTrue(wait_for((self.root / path).is_file))
        os.write(self.input, b"staX\x7fts Star\tTom\t\r")
        self.expect(path.encode())
        self.expect(b"complete  5 / 5 verified bytes")
        self.expect(b"> ")
        self.command("moni\t")
        self.expect(b"monitor on\r\n")
        self.expect(b"> ")
        os.write(self.input, b"sta")
        self.expect(b"sta")
        reader.stat(2)
        self.expect(b"stat 2  client ")
        self.expect(b"> sta")
        self.command("ts " + path)
        self.expect(b"complete  5 / 5 verified bytes")
        self.command("monitor")
        self.expect(b"monitor off\r\n")

    def test_tab_finds_sqlite_only_names_and_public_import_candidates(self):
        name = "An episode (2026).mkv"
        local = "Unindexed episode.mkv"
        (self.root / local).write_bytes(b"xyz")
        target = self.stack.enter_context(MockP9Server({name: b"abc"}, latency_ms=0))
        reader = self.reader(self.start(target, tty=True), [])
        self.assertEqual([s["name"] for s in reader.readdir(2, 8192)], [name])
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertTrue(wait_for(lambda: db.execute(
                "SELECT 1 FROM metadata WHERE path=? AND kind=0", (name,)).fetchone()))
        self.assertFalse((self.root / name).exists())
        before = target.read_count("")
        self.command('stats "An ep\t')
        self.expect(f'"{name}"'.encode())
        self.expect(b"> ")
        self.command("stat Unin\t")
        self.expect(local.encode())
        self.expect(b"unindexed path")
        self.assertEqual(target.read_count(""), before)
        self.assertEqual(target.read_count(name), 0)
        os.write(self.input, b"stats .p9-proxy-m\t\r")
        self.assertNotIn(b".p9-proxy-meta", self.expect(b"unindexed path"))

    def test_enter_after_directory_completion_looks_up_its_listing(self):
        folder = "Space Station"
        target = self.stack.enter_context(MockP9Server(
            {folder: MockNode(is_dir=True), folder + "/episode": b"abc"}, latency_ms=0))
        reader = self.reader(self.start(target, tty=True), [folder])
        self.assertEqual([s["name"] for s in reader.readdir(2, 8192)], ["episode"])
        # Tab completion needs the directory snapshot in the index.
        with closing(sqlite3.connect(self.root / ".p9-proxy-meta/index.sqlite")) as db:
            self.assertTrue(wait_for(lambda: db.execute(
                "SELECT 1 FROM metadata WHERE path=? AND kind=1", (folder,)).fetchone()))
        for command in ["stats Spa\t", 'stats "Spa\t']:
            self.command(command)
            self.expect(b"Space Station/")
            self.expect(b"directory  1 entries")
            self.expect(b"> ")

    def test_pipes_accept_raw_quoted_and_escaped_paths(self):
        name = "Tomorrow's Enterprise (2).mkv"
        target = self.stack.enter_context(MockP9Server({name: b"data", "all": b"x"}, latency_ms=0))
        port = self.start(target)
        self.assertEqual(self.reader(port, [name]).read(2, 0, 4), b"data")
        self.assertEqual(self.reader(port, ["all"]).read(2, 0, 1), b"x")
        for spelling in [name, f'"{name}"', shlex.quote(name), r"Tomorrow\'s\ Enterprise\ \(2\).mkv"]:
            self.command("stats " + spelling)
            self.assertEqual(self.expect(b"\n"), b"tree 1  complete  4 / 4 verified bytes\n")
        self.command('invalidate "all"')
        self.command("stat all")
        self.assertIn(b"invalidated", self.expect(b"\n"))
        self.command("stat " + name)
        self.assertIn(b"complete  4 / 4", self.expect(b"\n"))

    def test_monitor_flag_captures_first_request_and_can_be_toggled_off(self):
        target = self.stack.enter_context(MockP9Server({}, latency_ms=0))
        reader = self.reader(self.start(target, "-m"))
        self.assertEqual(self.expect(b"\n"), b"monitor on\n")
        self.expect(b"version msize=8192  client ")
        self.expect(b"attach 1  client ")
        self.command("monitor")
        self.expect(b"monitor off\n")
        reader.stat(1)
        self.assertTrue(wait_for(lambda: not self.active()))

    def test_standalone_monitor_with_closed_stdin(self):
        proxy = self.stack.enter_context(ProxyProcess(["--monitor", "--standalone", "--root", self.root]))
        proxy.proc.stdin.close()
        self.out = proxy.proc.stdout.fileno()
        self.reader(proxy.port).stat(1)
        self.expect(b"version msize=8192  client ")
        self.expect(b"stat 1  client ")

    def test_monitor_shows_fid_block_tag_and_direction_without_payload(self):
        name = "sample"
        offset = 2 * MIB + 21
        data = b"a" * offset + b"private contents"
        target = self.stack.enter_context(MockP9Server({name: data}, latency_ms=0))
        port = self.start(target)
        self.command("monitor")
        self.assertEqual(self.expect(b"\n"), b"monitor on\n")
        start_ms = time.time_ns() // 1_000_000
        reader = self.reader(port, [name])
        reader.stat(2)
        self.assertEqual(reader.read(2, offset, 16), data[offset:])
        first = self.expect(b"stat 2  client ")
        self.assertIn(b"walk 1 -> 2/sample  client ", first)
        events = self.expect(b"read 2 2 offset=2097173 count=16  client ")
        self.assertIn(b"tag=", events)
        self.command("monitor off")
        events += self.expect(b"monitor off\n")
        end_ms = time.time_ns() // 1_000_000
        for line in (first + events).splitlines()[:-1]:
            self.assertRegex(line, rb"^\d+\.\d{3} ")
            timestamp = int(line.split()[0].replace(b".", b""))
            self.assertLessEqual(start_ms, timestamp)
            self.assertLessEqual(timestamp, end_ms)
        self.assertRegex(events, rb"read \d+ 2 offset=2097173 count=16  secondary conn=\d+ tag=\d+")
        self.assertNotIn(data[offset:], events)
        self.assertEqual(reader.read(2, offset, 16), data[offset:])
        self.assertTrue(wait_for(lambda: not self.active()))

    def test_active_download_and_stat_retire_on_completion(self):
        target = self.stack.enter_context(GateServer({"sample": b"abcde"}, latency_ms=0))
        reader = self.reader(self.start(target, "--readahead", "0"), ["sample"])
        target.hold = Tstat
        send_frame(reader.sock, Tread, 99, u32(2) + u64(1) + u32(3))
        target.held(1)
        self.assertTrue(any("stat " in row and "sample" in row for row in self.active()))
        target.hold = Tread
        target.release(None)
        target.held(1)
        self.assertTrue(any("download " in row and "offset=1 count=3  sample" in row for row in self.active()))
        target.release(1)
        self.assertEqual(parse_rread(recv_frame(reader.sock)[2]), b"bcd")
        self.assertTrue(wait_for(lambda: not self.active()))

    def test_active_background_readahead(self):
        target = self.stack.enter_context(ReadaheadGate(
            {"movie": bytes(512 * 1024)}, latency_ms=0, max_msize=8192))
        target.hold = None
        reader = self.reader(self.start(target), ["movie"])
        unit = 8192 - 11
        self.assertEqual(len(reader.read(2, 0, unit)), unit)

        def first_window_ready():
            self.command("stats movie")
            return f"partial  {3 * unit} /".encode() in self.expect(b"\n")

        self.assertTrue(wait_for(first_window_ready))
        target.hold = Tread
        self.assertEqual(len(reader.read(2, unit, unit)), unit)
        target.held(3)
        self.assertTrue(any("readahead " in row and "movie" in row for row in self.active()))
        target.hold = None
        for offset, _ in list(target.pending.values()):
            target.release(offset)
        self.assertTrue(wait_for(lambda: not self.active()))

    def test_monitor_identifies_stalled_validation_and_waiting_client(self):
        unit = 8192 - 11
        target = self.stack.enter_context(ReadaheadGate(
            {"movie": b"a" * (3 * unit)}, latency_ms=0, max_msize=8192))
        reader = self.reader(self.start(target, "--data-connections", "2", "--pipeline-depth", "2"), ["movie"])
        self.assertEqual(len(reader.read(2, 0, unit)), unit)
        target.held(2)
        target.release(2 * unit)

        def last_stripe_ready():
            self.command("stats movie")
            return f"partial  {2 * unit} /".encode() in self.expect(b"\n")

        self.assertTrue(wait_for(last_stripe_ready))
        target.hold = Tstat
        target.release(unit)
        _, tag = target.held(1)[0]
        target.hold = None
        send_frame(reader.sock, Tread, 99, u32(2) + u64(unit) + u32(unit))
        self.assertTrue(wait_for(lambda: any("waiting for readahead" in row for row in self.active())))
        self.command("monitor on")
        self.expect(b"monitor on\n")
        self.assertEqual(parse_rread(recv_frame(reader.sock)[2]), b"a" * unit)
        self.expect(b"retry Rstat  secondary conn=")
        self.assertRegex(self.expect(b"\n"), fr"^\d+ tag={tag} offset={unit} elapsed_ms=\d+".encode())
        self.expect(b"slow readahead  client conn=")
        self.assertIn(f"tag=99 offset={unit} elapsed_ms=".encode(), self.expect(b"\n"))
        self.expect(b"slow Rread  client conn=")
        self.assertIn(f"tag=99 offset={unit} elapsed_ms=".encode(), self.expect(b"\n"))

    def test_active_scan_reports_verified_bytes_after_close(self):
        tree = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        name = "film with spaces"
        for directory in (tree, self.root):
            (directory / name).write_bytes(b"x" * (MIB + 5))
        os.utime(tree / name, (1_600_000_000, 1_600_000_000))
        server = self.stack.enter_context(ProxyProcess(["--standalone", "--root", tree]))
        link = self.stack.enter_context(ImportLink(server.port))
        link.hold = 2
        self.stack.callback(link.release.set)
        reader = self.reader(self.start(link), [name])
        self.assertEqual(reader.read(2, 0, 4), b"xxxx")
        self.assertTrue(link.held.wait(2))
        reader.close()
        jobs = self.active()
        self.assertTrue(any("scan " in row and "1048576 / 1048581 verified bytes  " + name in row for row in jobs), jobs)
        link.release.set()
        self.assertTrue(wait_for(lambda: not self.active()))
