#!/usr/bin/env python3
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Combine an unsigned host payload with its separately made manifest signature.

The release packager writes `ctrldb_<version>_host_linux_amd64_unsigned.tar.gz`.
The release signer signs that payload's exact `release-manifest.json` (P-256,
SHA-256, DER). This tool checks the signature independently with OpenSSL and
writes the uncompressed, sorted USTAR archive that the host installer reads
(`host-release.tar`). It never signs, holds a private key, or publishes.
"""

import argparse
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

SCRIPT = Path(__file__).resolve().with_name("package-release.py")
SPEC = importlib.util.spec_from_file_location("package_release", SCRIPT)
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)

BLOCK = 512


def unsigned_payload(data):
    """Read the packager's archive: regular files only, manifest present, signature absent."""
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)), mode="r:") as archive:
        for member in archive:
            if not member.isfile() or member.name in entries or member.name.startswith("/") or ".." in member.name.split("/"):
                raise ValueError("unsigned host payload contains an unexpected entry")
            with archive.extractfile(member) as content:
                entries[member.name] = (content.read(), member.mode, member.mtime)
    if "release-manifest.json" not in entries or "release-manifest.sig" in entries:
        raise ValueError("unsigned host payload must contain only the manifest and its files")
    manifest = entries["release-manifest.json"][0]
    document = json.loads(manifest)
    if document.get("schema") != "HostReleaseV1" or document.get("platform") != "linux/amd64":
        raise ValueError("unsupported host release manifest")
    listed = {item["name"]: (item["sha256"], item["mode"]) for item in document["files"]}
    actual = {name: (hashlib.sha256(content).hexdigest(), mode)
              for name, (content, mode, _) in entries.items() if name != "release-manifest.json"}
    if listed != actual or len(listed) != len(document["files"]):
        raise ValueError("host payload files do not match the release manifest")
    if json.dumps(document, separators=(",", ":")).encode() != manifest:
        raise ValueError("host release manifest is not canonical")
    return entries, document


def verify_signature(manifest, signature, public_key):
    """Independent check with OpenSSL; the Go installer verifies again before use."""
    openssl = shutil.which("openssl")
    if not openssl:
        raise ValueError("openssl is required to verify the release signature")
    with tempfile.TemporaryDirectory(prefix="ctrldb-host-signature-") as temporary:
        paths = {}
        for name, data in (("manifest", manifest), ("signature", signature), ("key.pem", public_key)):
            paths[name] = Path(temporary) / name
            paths[name].write_bytes(data)
        result = subprocess.run([openssl, "dgst", "-sha256", "-verify", str(paths["key.pem"]),
                                 "-signature", str(paths["signature"]), str(paths["manifest"])],
                                capture_output=True, timeout=60)
    if result.returncode != 0:
        raise ValueError("release signature does not verify with the release public key")


def ustar(entries):
    """Sorted USTAR records followed by exactly two zero blocks, as hostinstall.ReadArchive requires."""
    output = bytearray()
    for name, (data, mode, mtime) in sorted(entries.items()):
        info = tarfile.TarInfo(name)
        info.size, info.mode, info.mtime = len(data), mode, mtime
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        output += info.tobuf(tarfile.USTAR_FORMAT, "utf-8", "strict")
        output += data + bytes(-len(data) % BLOCK)
    return bytes(output + bytes(2 * BLOCK))


def assemble(unsigned, signature, public_key):
    public_key = PACKAGE.release_public_key(public_key)
    if not 8 <= len(signature) <= 72 or signature[0] != 0x30:
        raise ValueError("release signature must be one DER-encoded P-256 ECDSA signature")
    entries, document = unsigned_payload(unsigned)
    manifest = entries["release-manifest.json"][0]
    verify_signature(manifest, signature, public_key)
    epochs = {mtime for _, _, mtime in entries.values()}
    if len(epochs) != 1:
        raise ValueError("unsigned host payload has inconsistent timestamps")
    entries["release-manifest.sig"] = (signature, 0o640, epochs.pop())
    archive = ustar(entries)
    report = {"schema": "HostReleaseAssemblyV1", "version": document["version"], "platform": document["platform"],
              "archiveSHA256": hashlib.sha256(archive).hexdigest(), "archiveBytes": len(archive),
              "manifestSHA256": hashlib.sha256(manifest).hexdigest(),
              "signatureSHA256": hashlib.sha256(signature).hexdigest(),
              "publicKeySHA256": hashlib.sha256(public_key).hexdigest(), "files": len(document["files"]),
              "published": False}
    return archive, report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--unsigned", required=True, type=Path, help="packager host payload (.tar.gz)")
    parser.add_argument("--signature", required=True, type=Path, help="DER signature of its release-manifest.json")
    parser.add_argument("--public-key", required=True, type=Path, help="PEM P-256 release public key")
    parser.add_argument("--output", required=True, type=Path, help="new host-release.tar path; existing files are refused")
    args = parser.parse_args()
    try:
        archive, report = assemble(args.unsigned.read_bytes(), args.signature.read_bytes(), args.public_key.read_bytes())
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.error(str(error))
    with args.output.open("xb") as handle:
        handle.write(archive)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
