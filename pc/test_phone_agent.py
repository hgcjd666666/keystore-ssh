"""Local-only serve lifecycle tests; all artifacts stay below KSV_TEST_ROOT."""
import concurrent.futures
import errno
import importlib.util
import os
from pathlib import Path
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = Path(os.environ.get("KSV_TEST_ROOT", ROOT.parents[1] / "review-tests")) / "pc"
SPEC = importlib.util.spec_from_file_location("phone_agent", ROOT / "pc/phone-agent.py")
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


class PumpTests(unittest.TestCase):
    def test_pumps_preserve_bidirectional_bytes_and_half_close_on_eof(self):
        client, client_proxy = socket.socketpair()
        upstream_proxy, upstream = socket.socketpair()
        threads = [
            threading.Thread(target=agent._pump, args=(client_proxy, upstream_proxy)),
            threading.Thread(target=agent._pump, args=(upstream_proxy, client_proxy)),
        ]
        try:
            for thread in threads:
                thread.start()
            client.sendall(b"ssh request\x00\xff")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(upstream.recv(64), b"ssh request\x00\xff")
            self.assertEqual(upstream.recv(1), b"")
            upstream.sendall(b"ssh response\xfe")
            upstream.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(64), b"ssh response\xfe")
            self.assertEqual(client.recv(1), b"")
            for thread in threads:
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive(), "pump did not finish after peer EOF")
        finally:
            for endpoint in (client, client_proxy, upstream_proxy, upstream):
                endpoint.close()

    def test_pump_error_unblocks_reverse_pump(self):
        waiting, waiting_peer = socket.socketpair()
        destination, destination_peer = socket.socketpair()

        class BrokenSource:
            def recv(self, size):
                raise OSError("simulated read failure")

            def shutdown(self, how):
                pass

        reverse = threading.Thread(target=agent._pump, args=(waiting, destination))
        try:
            reverse.start()
            agent._pump(BrokenSource(), waiting)
            reverse.join(timeout=2)
            self.assertFalse(reverse.is_alive(), "socket error left reverse pump blocked")
        finally:
            for endpoint in (waiting, waiting_peer, destination, destination_peer):
                endpoint.close()


class ServeSocketTests(unittest.TestCase):
    def setUp(self):
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        self.workspace = tempfile.TemporaryDirectory(prefix="socket-", dir=ARTIFACTS)
        self.addCleanup(self.workspace.cleanup)
        self.path = Path(self.workspace.name) / "agent.sock"

    def endpoint(self):
        endpoint = agent._ServeSocket(str(self.path))
        self.addCleanup(endpoint.close)
        return endpoint

    def test_regular_file_and_symlinks_are_untouched(self):
        self.path.write_bytes(b"keep me")
        with self.assertRaises(RuntimeError):
            self.endpoint()
        self.assertEqual(self.path.read_bytes(), b"keep me")
        self.path.unlink()
        target = self.path.with_name("target")
        target.write_bytes(b"target")
        for destination in (target, self.path.with_name("missing")):
            with self.subTest(destination=destination):
                self.path.symlink_to(destination)
                with self.assertRaises(RuntimeError):
                    self.endpoint()
                self.assertTrue(self.path.is_symlink())
                self.path.unlink()
        self.assertEqual(target.read_bytes(), b"target")

    def test_lock_symlink_is_not_followed(self):
        target = self.path.with_name("target")
        target.write_bytes(b"keep lock target")
        lock = Path(str(self.path) + ".lock")
        lock.symlink_to(target)
        with self.assertRaises(OSError):
            self.endpoint()
        self.assertTrue(lock.is_symlink())
        self.assertEqual(target.read_bytes(), b"keep lock target")
        self.assertFalse(self.path.exists())

    def test_active_socket_without_sidecar_is_preserved(self):
        with socket.socket(socket.AF_UNIX) as existing:
            existing.bind(str(self.path))
            existing.listen(16)
            before = self.path.stat().st_ino
            with self.assertRaisesRegex(RuntimeError, "仍在监听"):
                self.endpoint()
            self.assertEqual(self.path.stat().st_ino, before)
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(str(self.path))

    def test_stale_socket_is_reclaimed_and_lock_inode_is_stable(self):
        with socket.socket(socket.AF_UNIX) as stale:
            stale.bind(str(self.path))
        first = self.endpoint()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        lock = Path(str(self.path) + ".lock")
        inode = lock.stat().st_ino
        first.close()
        self.assertFalse(self.path.exists())
        self.assertEqual(lock.stat().st_ino, inode)
        second = self.endpoint()
        self.assertEqual(lock.stat().st_ino, inode)
        second.close()
        second.close()

    def test_competing_starts_have_exactly_one_owner(self):
        barrier = threading.Barrier(12)
        def start():
            barrier.wait(timeout=5)
            try:
                return agent._ServeSocket(str(self.path))
            except RuntimeError:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            endpoints = list(pool.map(lambda _: start(), range(12)))
        owners = [endpoint for endpoint in endpoints if endpoint is not None]
        for endpoint in owners:
            self.addCleanup(endpoint.close)
        self.assertEqual(len(owners), 1)
        inode = self.path.stat().st_ino
        with self.assertRaisesRegex(RuntimeError, "已有"):
            self.endpoint()
        self.assertEqual(self.path.stat().st_ino, inode)
        owners[0].close()
        self.endpoint()

    def test_cleanup_does_not_remove_replacement_file_socket_or_symlink(self):
        for kind in ("file", "socket", "symlink"):
            with self.subTest(kind=kind):
                owner = self.endpoint()
                self.path.unlink()
                replacement = None
                if kind == "file":
                    self.path.write_bytes(b"replacement")
                elif kind == "socket":
                    replacement = socket.socket(socket.AF_UNIX)
                    self.addCleanup(replacement.close)
                    replacement.bind(str(self.path))
                    replacement.listen(1)
                else:
                    self.path.symlink_to("missing")
                inode = self.path.lstat().st_ino
                owner.close()
                self.assertEqual(self.path.lstat().st_ino, inode)
                self.path.unlink()
                if replacement is not None:
                    replacement.close()

    def test_stale_probe_replacement_race_is_not_deleted(self):
        with socket.socket(socket.AF_UNIX) as stale:
            stale.bind(str(self.path))
        original = agent._ServeSocket._stat
        calls = 0
        def replaced(endpoint, name):
            nonlocal calls
            if name == self.path.name:
                calls += 1
                if calls == 2:
                    self.path.unlink()
                    self.path.write_bytes(b"raced replacement")
            return original(endpoint, name)
        with mock.patch.object(agent._ServeSocket, "_stat", replaced):
            with self.assertRaisesRegex(RuntimeError, "已被替换"):
                self.endpoint()
        self.assertEqual(self.path.read_bytes(), b"raced replacement")

    def test_unproven_stale_socket_is_not_deleted(self):
        with socket.socket(socket.AF_UNIX) as stale:
            stale.bind(str(self.path))
        before = self.path.stat().st_ino
        for error in (OSError(errno.EACCES, "denied"), OSError(errno.EAGAIN, "busy"),
                      socket.timeout("backlog full")):
            with self.subTest(error=error):
                with mock.patch.object(socket.socket, "connect", side_effect=error):
                    with self.assertRaisesRegex(RuntimeError, "无法确认"):
                        self.endpoint()
                self.assertEqual(self.path.stat().st_ino, before)

    def test_lock_replacement_during_acquisition_fails_closed(self):
        import fcntl
        real_flock = fcntl.flock
        lock = Path(str(self.path) + ".lock")
        def replace_lock(fd, flags):
            real_flock(fd, flags)
            lock.rename(lock.with_suffix(".retired"))
            lock.write_bytes(b"replacement lock")
        with mock.patch.object(fcntl, "flock", replace_lock):
            with self.assertRaisesRegex(RuntimeError, "锁文件已被替换"):
                self.endpoint()
        self.assertEqual(lock.read_bytes(), b"replacement lock")
        self.assertFalse(self.path.exists())

    def test_real_cli_duplicate_and_sigterm_cleanup(self):
        command = [sys.executable, "-B", str(ROOT / "pc/phone-agent.py"), "serve",
                   "--host", "127.0.0.1", "--port", "9", "--sock", str(self.path)]
        first = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        def stop():
            if first.poll() is None:
                first.kill()
            first.communicate(timeout=5)
        self.addCleanup(stop)
        with selectors.DefaultSelector() as selector:
            selector.register(first.stdout, selectors.EVENT_READ)
            self.assertTrue(selector.select(timeout=5), "serve did not report readiness")
        self.assertIn("[phone-agent] unix", first.stdout.readline())
        inode = self.path.stat().st_ino
        duplicate = subprocess.run(command, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(duplicate.returncode, 0)
        self.assertEqual(self.path.stat().st_ino, inode)
        first.send_signal(signal.SIGTERM)
        first.communicate(timeout=5)
        self.assertEqual(first.returncode, 0)
        self.assertFalse(self.path.exists())
        self.assertTrue(Path(str(self.path) + ".lock").exists())


if __name__ == "__main__":
    unittest.main()
