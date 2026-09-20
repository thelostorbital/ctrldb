# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Receiver failure tests; simulated exec/seals are not live Linux acceptance."""
import contextlib
import datetime
import hashlib
import importlib.util
import os
from pathlib import Path
import struct
import tempfile
import types
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("receiver", Path(__file__).with_name("bootstrap.py"))
receiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receiver)


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.payload = b"\x7fELF\x02\x01" + bytes(100)
        self.archive = b"archive-must-remain-on-stdin"
        expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.args = [hashlib.sha256(self.payload).hexdigest(), "a" * 64, "ctrldb-test",
                     "op-0123456789abcdef", expiry, "example-project", "us-central1-a", "12345"]
        self.values = {"project/project-id": "example-project", "instance/id": "12345",
                       "instance/zone": "projects/123456789/zones/us-central1-a"}

    @contextlib.contextmanager
    def platform(self, data):
        # Real descriptor reads exercise exact framing without Python buffering.
        with tempfile.TemporaryFile() as source, tempfile.TemporaryFile() as executable:
            source.write(data)
            source.seek(0)
            real_read = os.read
            fd = os.dup(executable.fileno())
            with contextlib.ExitStack() as patches:
                patches.enter_context(mock.patch.object(receiver.sys, "platform", "linux"))
                patches.enter_context(mock.patch.object(receiver.os, "uname", return_value=types.SimpleNamespace(machine="x86_64")))
                patches.enter_context(mock.patch.object(receiver.os, "geteuid", return_value=0))
                patches.enter_context(mock.patch.object(receiver.os, "read", side_effect=lambda source_fd, size: real_read(source.fileno() if source_fd == 0 else source_fd, size)))
                patches.enter_context(mock.patch.object(receiver.signal, "signal"))
                patches.enter_context(mock.patch.object(receiver.signal, "setitimer"))
                patches.enter_context(mock.patch.object(receiver, "metadata", side_effect=lambda path: self.values[path]))
                create = patches.enter_context(mock.patch.object(receiver.os, "memfd_create", create=True, return_value=fd))
                for name, value in [("MFD_CLOEXEC", 1), ("MFD_ALLOW_SEALING", 2)]:
                    patches.enter_context(mock.patch.object(receiver.os, name, value, create=True))
                for name, value in [("F_SEAL_WRITE", 8), ("F_SEAL_GROW", 4), ("F_SEAL_SHRINK", 2), ("F_SEAL_SEAL", 1), ("F_ADD_SEALS", 1033), ("F_GET_SEALS", 1034)]:
                    patches.enter_context(mock.patch.object(receiver.fcntl, name, value, create=True))
                seal = patches.enter_context(mock.patch.object(receiver.fcntl, "fcntl", return_value=15))
                execute = patches.enter_context(mock.patch.object(receiver.os, "execve"))
                try:
                    yield source, executable, create, seal, execute
                finally:
                    if not create.called:
                        os.close(fd)

    def test_exact_frame_keeps_archive_for_installer(self):
        data = struct.pack(">Q", len(self.payload)) + self.payload + self.archive
        with self.platform(data) as (source, executable, create, seal, execute):
            receiver.main(self.args)
            self.assertEqual(source.read(), self.archive)
            executable.seek(0)
            self.assertEqual(executable.read(), self.payload)
            self.assertEqual(seal.call_count, 2)
            fd, argv, env = execute.call_args.args
            self.assertEqual(fd, create.return_value)
            self.assertEqual(argv, ["ctrldb-bootstrap", "install", "--approved-digest", self.args[1], "--stack-name", self.args[2], "--operation-id", self.args[3], "--expires-at", self.args[4]])
            self.assertEqual(env, {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})

    def test_rejects_identity_payload_and_argument_changes_before_exec(self):
        for fault in ["project", "instance", "zone", "header", "short", "oversized", "digest", "elf", "expired", "stack", "operation", "extra"]:
            with self.subTest(fault=fault):
                self.setUp()
                data = struct.pack(">Q", len(self.payload)) + self.payload
                if fault in ("project", "instance", "zone"):
                    path = {"project": "project/project-id", "instance": "instance/id", "zone": "instance/zone"}[fault]
                    self.values[path] = "foreign"
                elif fault == "header": data = b"short"
                elif fault == "short": data = data[:-1]
                elif fault == "oversized": data = struct.pack(">Q", 128 * 1024 * 1024 + 1)
                elif fault == "digest": self.args[0] = "f" * 64
                elif fault == "elf": data = data[:8] + b"badELF" + data[14:]
                elif fault == "expired": self.args[4] = "2000-01-01T00:00:00Z"
                elif fault == "stack": self.args[2] = "ctrldb-test;id"
                elif fault == "operation": self.args[3] = "op-0123456789abcdef;id"
                elif fault == "extra": self.args.append("extra")
                with self.platform(data) as (_, _, create, _, execute):
                    with self.assertRaises(ValueError): receiver.main(self.args)
                    create.assert_not_called()
                    execute.assert_not_called()

    def test_missing_seals_prevent_exec(self):
        data = struct.pack(">Q", len(self.payload)) + self.payload
        with self.platform(data) as (_, _, _, seal, execute):
            seal.return_value = 0
            with self.assertRaises(ValueError): receiver.main(self.args)
            execute.assert_not_called()

    def test_redirect_is_refused(self):
        with self.assertRaises(ValueError):
            receiver.NoRedirect().redirect_request(None, None, 302, "redirect", {}, "http://example.invalid")


if __name__ == "__main__":
    unittest.main()
