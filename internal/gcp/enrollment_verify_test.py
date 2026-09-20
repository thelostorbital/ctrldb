# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Actual temporary filesystem tests; root ownership is simulated, not live proof."""
import base64
import builtins
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest

CODE = (Path(__file__).parent.parent / "hosttransport" / "enrollment_verify.py").read_text()

class EnrollmentVerifier(unittest.TestCase):
    def execute(self, root, args, fault):
        proxy = types.SimpleNamespace(**{name: getattr(os, name) for name in dir(os)})
        def info(s):
            values = {name: getattr(s, name) for name in dir(s) if name.startswith("st_")}
            values.update(st_uid=123 if fault == "owner" else 0, st_gid=0)
            return types.SimpleNamespace(**values)
        reads = 0
        def opened(path, flags, *a, **kw):
            nonlocal reads
            if path == "controller-session.pub":
                reads += 1
                if reads == 2 and fault == "replacement":
                    target = root / "ctrldb-test" / path
                    data = target.read_bytes()
                    target.rename(target.with_name("old-key"))
                    target.write_bytes(data)
                    target.chmod(0o600)
                if reads == 2 and fault == "directory-replacement":
                    (root / "ctrldb-test").rename(root / "old-stack")
                    (root / "ctrldb-test").mkdir(mode=0o700)
            return os.open(str(root) if path == "/opt" else path, flags, *a, **kw)
        proxy.open = opened
        proxy.fstat = lambda fd: info(os.fstat(fd))
        proxy.stat = lambda *a, **kw: info(os.stat(*a, **kw))
        proxy.geteuid = lambda: 0
        importer = builtins.__import__
        def imported(name, *a, **kw):
            if name == "os": return proxy
            if name == "sys": return types.SimpleNamespace(argv=args)
            return importer(name, *a, **kw)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exec(compile(CODE, "enrollment_verify.py", "exec"), {"__builtins__": dict(vars(builtins), __import__=imported)})
        return json.loads(output.getvalue())

    def test_exact_bytes_and_unsafe_filesystem_refusals(self):
        for fault in ("valid", "key", "input", "result", "missing", "mode", "owner", "symlink", "fifo", "hardlink", "oversized", "stack-mode", "stack-symlink", "replacement", "directory-replacement", "path"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                stack = root / "ctrldb-test"
                stack.mkdir(mode=0o700)
                payload = {"controller-session.pub": b"k" * 32, "operation-input.json": b"synthetic runner",
                           "controller-enrollment.intent.json": b"synthetic intent", "controller-enrollment.result.json": b"synthetic result"}
                for name, data in payload.items():
                    (stack / name).write_bytes(data)
                    (stack / name).chmod(0o600)
                hashes = [hashlib.sha256(payload[name]).hexdigest() for name in ("controller-session.pub", "operation-input.json", "controller-enrollment.result.json")]
                args = ["verify", "ctrldb-test", *hashes]
                key = stack / "controller-session.pub"
                if fault in ("key", "input", "result"):
                    name = {"key":"controller-session.pub", "input":"operation-input.json", "result":"controller-enrollment.result.json"}[fault]
                    (stack / name).write_bytes(b"changed")
                if fault == "missing": key.unlink()
                if fault == "mode": key.chmod(0o644)
                if fault == "symlink":
                    key.unlink()
                    key.symlink_to("operation-input.json")
                if fault == "fifo":
                    key.unlink()
                    os.mkfifo(key, 0o600)
                if fault == "hardlink": os.link(key, stack / "other-key")
                if fault == "oversized": (stack / "controller-enrollment.intent.json").write_bytes(b"x" * 4097)
                if fault == "stack-mode": stack.chmod(0o755)
                if fault == "stack-symlink":
                    stack.rename(root / "other")
                    stack.symlink_to("other")
                if fault == "path": args[1] = "../ctrldb-test"
                if fault == "valid":
                    result = self.execute(root, args, fault)
                    self.assertEqual(base64.b64decode(result["Intent"]), payload["controller-enrollment.intent.json"])
                    self.assertEqual(base64.b64decode(result["Result"]), payload["controller-enrollment.result.json"])
                else:
                    with self.assertRaises((AssertionError, OSError)):
                        self.execute(root, args, fault)

if __name__ == "__main__":
    unittest.main()
