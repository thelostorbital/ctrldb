# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Verifier regressions on private temporary files; root identity is simulated."""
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

CODE = (Path(__file__).parent.parent / "hosttransport" / "bootstrap_verify.py").read_text()


def sha(data):
    return hashlib.sha256(data).hexdigest()


class InstallationVerifier(unittest.TestCase):
    def fixture(self, root, stack_name="ctrldb-installer-test"):
        operation = "op-0123456789abcdef"
        payload = {"ctrldb-agent": b"synthetic-agent", "ctrldb-run": b"synthetic-runner",
                   "AGENT-CHECKSUMS.txt": b"synthetic-catalog", "scripts/mdb-example.js": b"synthetic-script"}
        entries = [dict(name=name, sha256=sha(data), mode=0o750 if name in ("ctrldb-agent", "ctrldb-run") else 0o640)
                   for name, data in sorted(payload.items())]
        manifest = json.dumps(dict(schema="HostReleaseV1", files=entries)).encode()
        bundle = sha(manifest)
        stack = root / stack_name
        release = stack / (".release-" + bundle)
        release.mkdir(parents=True, mode=0o700)
        stack.chmod(0o700)
        (release / "scripts").mkdir(mode=0o700)
        (stack / "bin").symlink_to(release.name)
        payload.update({"release-manifest.json": manifest, "release-manifest.sig": b"signature",
                        "release-key.pem": b"public-key", "INSTALLATION.json": json.dumps(dict(Schema="HostInstallationV1", Digest=bundle)).encode()})
        for name, data in payload.items():
            path = release / name
            path.write_bytes(data)
            path.chmod(0o750 if name in ("ctrldb-agent", "ctrldb-run") else 0o640)
        intent = dict(state="intent", operation=operation, digest=bundle, stack=stack_name, stackCreated=False)
        result = json.dumps(dict(state="installed")).encode()
        for kind, data in [("intent", json.dumps(intent).encode()), ("result", result)]:
            path = root / (".ctrldb-" + operation + "." + kind + ".json")
            path.write_bytes(data)
            path.chmod(0o600)
        args = ["verifier", bundle, sha(b"public-key"), sha(b"signature"), sha(result), operation, stack_name]
        return release, args

    def execute(self, root, args, foreign_owner=False):
        real_open = os.open
        real_stat = os.fstat

        def opened(path, flags, *positional, **keywords):
            return real_open(str(root) if path == "/opt" else path, flags, *positional, **keywords)

        def info(fd):
            actual = real_stat(fd)
            return types.SimpleNamespace(st_uid=123 if foreign_owner else 0, st_gid=0,
                                         st_mode=actual.st_mode, st_size=actual.st_size,
                                         st_dev=actual.st_dev, st_ino=actual.st_ino)

        proxy = types.SimpleNamespace(**{name: getattr(os, name) for name in dir(os)})
        proxy.open, proxy.fstat, proxy.geteuid = opened, info, lambda: 0
        importer = builtins.__import__

        def imported(name, *a, **kw):
            if name == "os": return proxy
            if name == "sys": return types.SimpleNamespace(argv=args)
            return importer(name, *a, **kw)

        environment = dict(vars(builtins), __import__=imported)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exec(compile(CODE, "bootstrap_install_verify.py", "exec"), {"__builtins__": environment})
        return json.loads(output.getvalue())

    def test_accepts_supported_stack_names_and_rejects_paths(self):
        for name in ("ctrldb", "ctrldb-staging", "ctrldb-installer-test"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as path:
                root = Path(path)
                _, args = self.fixture(root, name)
                self.assertEqual(self.execute(root, args)["Schema"], "HostInstallationVerificationV1")
                args[-1] = "../" + name
                with self.assertRaises(AssertionError):
                    self.execute(root, args)

    def test_checks_real_file_bytes_and_rejects_changes(self):
        for fault in ("none", "payload", "signature", "public-key", "mode", "symlink", "activation", "receipt", "owner", "scripts-mode"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as path:
                root = Path(path)
                release, args = self.fixture(root)
                if fault == "payload": (release / "ctrldb-agent").write_bytes(b"changed")
                if fault == "signature": (release / "release-manifest.sig").write_bytes(b"changed")
                if fault == "public-key": (release / "release-key.pem").write_bytes(b"changed")
                if fault == "mode": (release / "ctrldb-agent").chmod(0o777)
                if fault == "scripts-mode": (release / "scripts").chmod(0o755)
                if fault == "symlink":
                    (release / "ctrldb-agent").unlink()
                    (release / "ctrldb-agent").symlink_to("ctrldb-run")
                if fault == "activation":
                    (release.parent / "bin").unlink()
                    (release.parent / "bin").symlink_to("foreign")
                if fault == "receipt": (root / (".ctrldb-" + args[-2] + ".result.json")).write_bytes(b"changed")
                if fault == "none":
                    result = self.execute(root, args)
                    self.assertEqual(result["Schema"], "HostInstallationVerificationV1")
                    self.assertEqual(result["Files"], 4)
                else:
                    with self.assertRaises((AssertionError, OSError)):
                        self.execute(root, args, fault == "owner")


if __name__ == "__main__":
    unittest.main()
