#!/usr/bin/env python3
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Source-archive boundaries must hold even if private files become tracked."""

import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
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


P256_KEY = (b"-----BEGIN PUBLIC KEY-----\n"
            b"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaC1+WP4Uw9miiCD2NIcdzBSKoxKF\n"
            b"XbicOYW3IdEtaqHmBw/DLBUdxMOBnD4gBobjmzkhiaLFxVfKKyI4J4aa2g==\n"
            b"-----END PUBLIC KEY-----\n")
OTHER_P256_KEY = (b"-----BEGIN PUBLIC KEY-----\n"
                  b"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEynLP8wM+tBZZUY0Lje6zfBCJxZXr\n"
                  b"vQ3gjjjd++32l3MetCvqeMW7BVjS2EgKsMH0Pyaeun8wCXQodxKl5Ae5KA==\n"
                  b"-----END PUBLIC KEY-----\n")
P384_KEY = (b"-----BEGIN PUBLIC KEY-----\n"
            b"MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEgqOet7VorM7OEpqkc6VXIXrBjCW5jIDQ\n"
            b"QvbqqRx8xxbIOZy6jLZjSfCCLjHOdaIsSFaoQcsqUVZH/3ElrL3clQs1hXlCOaMy\n"
            b"eQw43rmRV2jA8+aZAq15dN0wgyf4LMNw\n"
            b"-----END PUBLIC KEY-----\n")


class LinkTimeTrustTest(unittest.TestCase):
    def test_release_key_must_be_one_p256_public_key(self):
        self.assertEqual(PACKAGE.release_public_key(P256_KEY), P256_KEY)
        for bad in (P384_KEY, P256_KEY.replace(b"\n", b"\r\n"), P256_KEY + P256_KEY, P256_KEY + b"extra\n",
                    P256_KEY.replace(b"PUBLIC KEY", b"EC PRIVATE KEY"), b"", P256_KEY.replace(b"MFkw", b"MFk!")):
            with self.subTest(bad=bad[:40]), self.assertRaises(ValueError):
                PACKAGE.release_public_key(bad)

    def test_linker_flags_stamp_only_what_was_requested(self):
        self.assertEqual(PACKAGE.linker_flags("0.1.1"), "-ldflags=-buildid=")
        self.assertEqual(PACKAGE.linker_flags("0.1.1", live_apply=True),
                         "-ldflags=-buildid= -X github.com/thelostorbital/ctrldb/internal/cli.liveApply=enabled")
        host = PACKAGE.linker_flags("0.1.1", release_key=P256_KEY).removeprefix("-ldflags=").split(" ")
        self.assertEqual(host[0], "-buildid=")
        self.assertEqual(host[1:3], ["-X", "main.releaseKeyBase64=" + base64.b64encode(P256_KEY).decode()])
        self.assertEqual(host[3:], ["-X", "main.releaseVersion=0.1.1"])
        with self.assertRaises(ValueError):
            PACKAGE.linker_flags("0.1.1", release_key=P384_KEY)

    def test_stamped_names_exist_in_the_commands(self):
        # Go silently ignores -X for a missing variable, which would ship an unusable build.
        root = SCRIPT.parent.parent
        self.assertIn("module " + PACKAGE.MODULE + "\n", (root / "go.mod").read_text())
        self.assertIn("\nvar liveApply string\n", (root / "internal/cli/provisioning_apply.go").read_text())
        for name in PACKAGE.HOST_COMMANDS:
            source = (root / "cmd" / name / "main.go").read_text()
            self.assertIn("\npackage main\n", source)
            self.assertIn("\nvar releaseKeyBase64 string\n", source)
            self.assertIn("\nvar releaseVersion string\n", source)

    def test_release_candidate_requires_live_apply_and_key_before_any_build(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "release.pem"
            key.write_bytes(P256_KEY)
            cases = [["--version", "0.1.1"], ["--version", "0.1.1", "--live-apply"],
                     ["--version", "0.1.1", "--release-public-key", str(key)],
                     ["--version", "0.1.1-dev", "--development", "--release-public-key", str(Path(directory) / "missing.pem")]]
            for arguments in cases:
                argv = ["package-release.py", *arguments, "--output", str(Path(directory) / "out")]
                with self.subTest(arguments=arguments), patch.object(PACKAGE, "command", side_effect=AssertionError("built")), \
                        patch("sys.argv", argv), patch("sys.stderr"), self.assertRaises(SystemExit) as exit:
                    PACKAGE.main()
                self.assertEqual(exit.exception.code, 2)


class ThirdPartyNoticesTest(unittest.TestCase):
    def test_notices_reproduce_each_linked_module_license_in_stable_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            layout = {"goroot": {"LICENSE": b"Go license\n", "PATENTS": b"Go patents\n", "README.md": b"no"},
                      "zeta": {"LICENSE.txt": b"zeta\n", "license.go": b"package zeta"},
                      "alpha": {"COPYING": b"alpha\n\n", "NOTICE": b"alpha notice\n", "LICENSE-APACHE": b"apache\n"}}
            for name, files in layout.items():
                (root / name).mkdir()
                for file, data in files.items():
                    (root / name / file).write_bytes(data)
            modules = {("example.test/zeta", "v1.0.0"): str(root / "zeta"), ("example.test/alpha", "v0.2.0"): str(root / "alpha")}
            text = PACKAGE.third_party_notices(("go1.27.3", root / "goroot"), modules).decode()
            titles = [line for line in text.splitlines() if line.startswith("==> ")]
            self.assertEqual(titles, ["==> Go standard library go1.27.3 (LICENSE) <==", "==> Go standard library go1.27.3 (PATENTS) <==",
                                      "==> example.test/alpha v0.2.0 (COPYING) <==", "==> example.test/alpha v0.2.0 (LICENSE-APACHE) <==",
                                      "==> example.test/alpha v0.2.0 (NOTICE) <==", "==> example.test/zeta v1.0.0 (LICENSE.txt) <=="])
            self.assertNotIn("package zeta", text)
            self.assertNotIn(directory, text)
            self.assertEqual(text, PACKAGE.third_party_notices(("go1.27.3", root / "goroot"), dict(reversed(list(modules.items())))).decode())
            (root / "zeta" / "LICENSE.txt").unlink()
            with self.assertRaisesRegex(ValueError, "no license file for example.test/zeta"):
                PACKAGE.third_party_notices(("go1.27.3", root / "goroot"), modules)

    def test_linked_modules_refuse_replacements_and_missing_sources(self):
        listing = b"\nexample.test/a\tv1.0.0\t/cache/a\n\nexample.test/a\tv1.0.0\t/cache/a\n"
        with patch.object(PACKAGE, "command", return_value=listing) as run:
            self.assertEqual(PACKAGE.linked_modules(Path("."), {}, [("linux/amd64", "./cmd/ctrldb"), ("darwin/arm64", "./cmd/ctrldb")]),
                             {("example.test/a", "v1.0.0"): "/cache/a"})
        self.assertEqual(run.call_args_list[1].kwargs["env"], {"GOOS": "darwin", "GOARCH": "arm64"})
        for bad in (b"example.test/a\tv1.0.0\t/cache/a\treplaced\n", b"example.test/a\tv1.0.0\t\n"):
            with self.subTest(bad=bad), patch.object(PACKAGE, "command", return_value=bad), self.assertRaises(ValueError):
                PACKAGE.linked_modules(Path("."), {}, [("linux/amd64", "./cmd/ctrldb")])


ASSEMBLER_SPEC = importlib.util.spec_from_file_location("assemble_host_release", SCRIPT.with_name("assemble-host-release.py"))
ASSEMBLER = importlib.util.module_from_spec(ASSEMBLER_SPEC)
ASSEMBLER_SPEC.loader.exec_module(ASSEMBLER)


class HostAssemblyTest(unittest.TestCase):
    """The committed signed fixture is also read by internal/hostinstall's Go installer test."""

    def setUp(self):
        testdata = SCRIPT.parent.parent / "internal/hostinstall/testdata"
        self.signed = (testdata / "packager-host-signed.tar").read_bytes()
        self.key = (testdata / "packager-host-public-key.txt").read_bytes()
        raw, binaries, scripts = HostReleaseTest.fixture(None)
        self.entries = PACKAGE.host_release_entries("0.1.1-dev", binaries, scripts)
        self.unsigned = PACKAGE.archive(self.entries, 1700000000)
        with tarfile.open(fileobj=io.BytesIO(self.signed)) as archive:
            self.signature = archive.extractfile("release-manifest.sig").read()

    def test_rebuilds_the_installer_fixture_byte_for_byte(self):
        archive, report = ASSEMBLER.assemble(self.unsigned, self.signature, self.key)
        self.assertEqual(archive, self.signed)
        self.assertEqual(report["archiveSHA256"], hashlib.sha256(self.signed).hexdigest())
        self.assertEqual(report["manifestSHA256"], "275f8a84aa6154a030f386a210fbcb7cfe57094d629e5a61b9416a4af68973aa")
        self.assertEqual(len(archive) % 512, 0)
        self.assertEqual(archive[-1024:], bytes(1024))
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            members = tar.getmembers()
        self.assertEqual([m.name for m in members], sorted(m.name for m in members))
        self.assertTrue(all(m.uid == 0 and m.gid == 0 and m.uname == "" and m.gname == "" for m in members))

    def test_rejects_wrong_signature_key_or_payload(self):
        changed = [(name, data + b"x" if name == "ctrldb-run" else data, mode) for name, data, mode in self.entries]
        extra = self.entries + [("release-manifest.sig", self.signature, 0o640)]
        cases = {"signature": (self.unsigned, self.signature[:-1] + bytes([self.signature[-1] ^ 1]), self.key),
                 "key": (self.unsigned, self.signature, OTHER_P256_KEY),
                 "payload": (PACKAGE.archive(changed, 1700000000), self.signature, self.key),
                 "signed-input": (PACKAGE.archive(extra, 1700000000), self.signature, self.key),
                 "not-gzip": (self.signed, self.signature, self.key)}
        for name, (unsigned, signature, key) in cases.items():
            with self.subTest(case=name), self.assertRaises((ValueError, OSError, tarfile.TarError)):
                ASSEMBLER.assemble(unsigned, signature, key)


if __name__ == "__main__":
    unittest.main()
