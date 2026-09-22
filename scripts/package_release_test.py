#!/usr/bin/env python3
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Source-archive boundaries must hold even if private files become tracked."""

import importlib.util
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


if __name__ == "__main__":
    unittest.main()
