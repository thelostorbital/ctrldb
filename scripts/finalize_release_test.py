#!/usr/bin/env python3
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""The signed release set is built only from a matching candidate and verified signatures."""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PACKAGE = load("package_release", "package-release.py")
FINALIZE = load("finalize_release", "finalize-release.py")
VERSION = "0.1.1"


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True, timeout=60).stdout


class FinalizeReleaseTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="ctrldb-finalize-test-"))
        self.addCleanup(shutil.rmtree, self.work)
        self.private = self.work / "key.pem"
        self.private.write_bytes(openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout"))
        self.public = openssl("ec", "-in", str(self.private), "-pubout")
        raw = json.loads((HERE.parent / "internal/hostinstall/testdata/packager-host.json").read_text())
        payload = {name: base64.b64decode(data) for name, data in raw["payload"].items()}
        binaries = {name: payload[name] for name in ("ctrldb-agent", "ctrldb-run")}
        scripts = {name.removeprefix("scripts/"): data for name, data in payload.items() if name.startswith("scripts/")}
        entries = PACKAGE.host_release_entries(VERSION, binaries, scripts)
        self.host_manifest = next(data for name, data, _ in entries if name == "release-manifest.json")
        self.artifacts = {
            f"ctrldb_{VERSION}_host_linux_amd64_unsigned.tar.gz": PACKAGE.archive(entries, 1700000000),
            f"ctrldb_{VERSION}_linux_amd64.tar.gz": b"cli archive",
            f"ctrldb-bootstrap_{VERSION}_linux_amd64": b"bootstrap",
            "sbom.cdx.json": b"{}\n",
        }
        self.manifest = {"schema": "LocalBuildManifestV1", "version": VERSION, "classification": "unsigned-release-candidate",
                         "sourceRevision": "a" * 40, "sourceModified": False,
                         "hostRelease": {"manifestSHA256": hashlib.sha256(self.host_manifest).hexdigest(),
                                         "releaseKeyEmbedded": True, "releaseKeySHA256": hashlib.sha256(self.public).hexdigest()}}

    def sign(self, data):
        return openssl("dgst", "-sha256", "-sign", str(self.private), data=data)

    def bundle(self, manifest=None, extra=None):
        directory = Path(tempfile.mkdtemp(dir=self.work))
        files = dict(self.artifacts, **(extra or {}))
        files["build-manifest.json"] = json.dumps(manifest or self.manifest).encode()
        for name, data in files.items():
            (directory / name).write_bytes(data)
        (directory / "SHA256SUMS").write_bytes(FINALIZE.render_sums(files))
        return directory

    def test_assembles_and_attaches_verified_signatures(self):
        files, report = FINALIZE.assemble(self.bundle(), self.public, self.sign(self.host_manifest))
        self.assertNotIn(f"ctrldb_{VERSION}_host_linux_amd64_unsigned.tar.gz", files)
        self.assertEqual(files[FINALIZE.PUBLIC_KEY_NAME], self.public)
        self.assertEqual(report["hostRelease"]["archive"], f"ctrldb_{VERSION}_host_linux_amd64.tar")
        self.assertEqual(report["publicKeySHA256"], hashlib.sha256(self.public).hexdigest())
        release = self.work / "release"
        release.mkdir()
        for name, data in files.items():
            (release / name).write_bytes(data)
        sums = FINALIZE.render_sums(files)
        (release / "SHA256SUMS").write_bytes(sums)
        signature = self.sign(sums)
        self.assertEqual(FINALIZE.attach(release, self.public, signature), signature)
        # The published check: the stored key verifies SHA256SUMS, which covers every file.
        (release / "SHA256SUMS.sig").write_bytes(signature)
        openssl("dgst", "-sha256", "-verify", str(release / FINALIZE.PUBLIC_KEY_NAME), "-signature",
                str(release / "SHA256SUMS.sig"), str(release / "SHA256SUMS"))
        with self.assertRaises(ValueError):
            FINALIZE.attach(release, self.public, self.sign(sums + b"x"))
        (release / "sbom.cdx.json").write_bytes(b"[]\n")
        with self.assertRaises(ValueError):
            FINALIZE.attach(release, self.public, signature)

    def test_refuses_bundles_that_are_not_this_signed_candidate(self):
        good = self.sign(self.host_manifest)
        other = Path(tempfile.mkdtemp(dir=self.work)) / "other.pem"
        other.write_bytes(openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout"))
        other_public = openssl("ec", "-in", str(other), "-pubout")
        tampered = self.bundle()
        (tampered / "sbom.cdx.json").write_bytes(b"[]\n")
        stray = self.bundle()
        (stray / "unlisted").write_bytes(b"x")
        cases = {
            "development": (self.bundle(dict(self.manifest, classification="development-only")), self.public, good),
            "dirty source": (self.bundle(dict(self.manifest, sourceModified=True)), self.public, good),
            "other key": (self.bundle(), other_public, good),
            "key not embedded": (self.bundle(dict(self.manifest, hostRelease=dict(self.manifest["hostRelease"], releaseKeyEmbedded=False))), self.public, good),
            "other host manifest": (self.bundle(dict(self.manifest, hostRelease=dict(self.manifest["hostRelease"], manifestSHA256="0" * 64))), self.public, good),
            "bad host signature": (self.bundle(), self.public, self.sign(self.host_manifest + b"x")),
            "changed file": (tampered, self.public, good),
            "unlisted file": (stray, self.public, good),
            "already signed": (self.bundle(extra={FINALIZE.PUBLIC_KEY_NAME: self.public}), self.public, good),
        }
        for name, (bundle, key, signature) in cases.items():
            with self.subTest(case=name), self.assertRaises((ValueError, KeyError)):
                FINALIZE.assemble(bundle, key, signature)

    def test_sums_must_be_in_the_packager_format(self):
        digest = "a" * 64
        for data in (b"", (digest + "  b\n" + digest + "  a\n").encode(), (digest + " *a\n").encode(),
                     (digest + "  ../a\n").encode(), (digest + "  a\n" + digest + "  a\n").encode()):
            with self.subTest(data=data), self.assertRaises(ValueError):
                FINALIZE.read_sums(data)
        self.assertEqual(FINALIZE.read_sums((digest + "  a\n").encode()), {"a": digest})


if __name__ == "__main__":
    unittest.main()
