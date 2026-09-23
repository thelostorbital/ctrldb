#!/usr/bin/env python3
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Source-archive boundaries must hold even if private files become tracked."""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("package-release.py")
SPEC = importlib.util.spec_from_file_location("package_release", SCRIPT)
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


class SourceSnapshotTest(unittest.TestCase):
    def test_untracked_private_file_is_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("public\n")
            (root / ".Codex").mkdir()
            (root / ".Codex" / "ledger.json").write_text("private\n")
            with patch.object(PACKAGE, "ROOT", root), patch.object(PACKAGE, "command", return_value=b"README.md\0"):
                self.assertEqual(PACKAGE.snapshot(), [("README.md", b"public\n", 0o644)])

    def test_tracked_private_roots_are_rejected(self):
        for name in (".Codex/ledger.json", ".codex/config.json", ".agents/state", "dist/bundle.tar.gz"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / name
                path.parent.mkdir(parents=True)
                path.write_text("private\n")
                with patch.object(PACKAGE, "ROOT", root), patch.object(PACKAGE, "command", return_value=name.encode() + b"\0"):
                    with self.assertRaisesRegex(ValueError, "private workspace files"):
                        PACKAGE.snapshot()


class HostReleaseTest(unittest.TestCase):
    def fixture(self):
        raw = json.loads((SCRIPT.parent.parent / "internal/hostinstall/testdata/packager-host.json").read_text())
        payload = {name: base64.b64decode(data) for name, data in raw["payload"].items()}
        binaries = {name: payload[name] for name in ("ctrldb-agent", "ctrldb-run")}
        scripts = {name.removeprefix("scripts/"): data for name, data in payload.items() if name.startswith("scripts/")}
        return raw, binaries, scripts

    def test_manifest_matches_go_installer_fixture(self):
        raw, binaries, scripts = self.fixture()
        entries = PACKAGE.host_release_entries("0.1.1-dev", binaries, scripts)
        data = {name: content for name, content, _ in entries}
        self.assertEqual(data.pop("release-manifest.json"), base64.b64decode(raw["manifest"]))
        self.assertEqual(data, {name: base64.b64decode(value) for name, value in raw["payload"].items()})
        self.assertNotIn("release-manifest.sig", data)
        self.assertNotIn("release-key.pem", data)
        self.assertEqual(entries, PACKAGE.host_release_entries("0.1.1-dev", dict(reversed(list(binaries.items()))), dict(reversed(list(scripts.items())))))
        document = json.loads(base64.b64decode(raw["manifest"]))
        for item in document["files"]:
            self.assertEqual(item["sha256"], hashlib.sha256(data[item["name"]]).hexdigest())
            self.assertEqual(item["mode"], 0o750 if item["name"] in binaries else 0o640)

    def test_partial_or_foreign_host_payload_is_rejected(self):
        _, binaries, scripts = self.fixture()
        cases = [("0.1.0-dev", binaries, scripts), ("0.1.11", binaries, scripts),
                 ("0.1.1-dev", {"ctrldb-agent": b"a"}, scripts),
                 ("0.1.1-dev", dict(binaries, extra=b"x"), scripts),
                 ("0.1.1-dev", dict(binaries, **{"ctrldb-run": b""}), scripts),
                 ("0.1.1-dev", binaries, {}),
                 ("0.1.1-dev", binaries, dict(scripts, **{"../other.js": b"x"}))]
        for version, host, catalog in cases:
            with self.subTest(version=version, host=list(host), catalog=list(catalog)):
                with self.assertRaises(ValueError):
                    PACKAGE.host_release_entries(version, host, catalog)


if __name__ == "__main__":
    unittest.main()
