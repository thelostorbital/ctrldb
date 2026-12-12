#!/usr/bin/env python3
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Turn a packaged release candidate into the signed release set, in two steps.

`assemble` checks the packager bundle against its SHA256SUMS and its build
manifest (a release candidate whose host commands embed exactly this public
key), assembles the installable host archive from the separately made host
manifest signature, and writes a new directory with the final files and a new
SHA256SUMS. The unsigned host payload is left out: the signed archive replaces it.

`attach` checks a signature of that SHA256SUMS with OpenSSL and stores it as
SHA256SUMS.sig. Both signatures are ECDSA P-256 over SHA-256, DER encoded, made
with the release key outside this tool. It never holds a private key or publishes.
"""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import tarfile

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PACKAGE = load("package_release", "package-release.py")
ASSEMBLER = load("assemble_host_release", "assemble-host-release.py")

PUBLIC_KEY_NAME = "ctrldb-release-public.pem"
SIGNING_REPORT = "release-signing.json"
SUMS_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)")


def read_sums(data):
    """Parse SHA256SUMS exactly as the packager writes it: sorted, unique, plain names."""
    names = {}
    for line in data.decode().splitlines():
        match = SUMS_LINE.fullmatch(line)
        if not match or match.group(2) in names:
            raise ValueError("SHA256SUMS is not in the packager's format")
        names[match.group(2)] = match.group(1)
    if not names or list(names) != sorted(names) or data != render_sums_digests(names):
        raise ValueError("SHA256SUMS is not in the packager's format")
    return names


def render_sums_digests(digests):
    return "".join(digest + "  " + name + "\n" for name, digest in sorted(digests.items())).encode()


def render_sums(files):
    return render_sums_digests({name: hashlib.sha256(data).hexdigest() for name, data in files.items()})


def read_directory(directory, expected):
    """Exactly the listed regular files, each matching its checksum."""
    present = sorted(path.name for path in directory.iterdir())
    if present != sorted(expected):
        raise ValueError("directory contents differ from SHA256SUMS")
    files = {}
    for name, digest in expected.items():
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("release entries must be regular files")
        files[name] = path.read_bytes()
        if hashlib.sha256(files[name]).hexdigest() != digest:
            raise ValueError(name + " does not match SHA256SUMS")
    return files


def assemble(bundle, public_key, host_signature):
    """Return the final file set (without SHA256SUMS) and the signing report."""
    public_key = PACKAGE.release_public_key(public_key)
    sums = (bundle / "SHA256SUMS").read_bytes()
    listed = read_sums(sums)
    files = read_directory(bundle, {**listed, "SHA256SUMS": hashlib.sha256(sums).hexdigest()})
    del files["SHA256SUMS"]
    manifest = json.loads(files["build-manifest.json"])
    version = manifest.get("version", "")
    host = manifest.get("hostRelease") or {}
    if (manifest.get("schema") != "LocalBuildManifestV1" or manifest.get("classification") != "unsigned-release-candidate"
            or manifest.get("sourceModified") is not False or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)):
        raise ValueError("only a clean release candidate bundle can be signed")
    if host.get("releaseKeyEmbedded") is not True or host.get("releaseKeySHA256") != hashlib.sha256(public_key).hexdigest():
        raise ValueError("the bundle's host commands do not embed this release public key")
    unsigned_name = f"ctrldb_{version}_host_linux_amd64_unsigned.tar.gz"
    signed_name = f"ctrldb_{version}_host_linux_amd64.tar"
    unsigned = files.pop(unsigned_name)
    if PUBLIC_KEY_NAME in files or signed_name in files or SIGNING_REPORT in files:
        raise ValueError("the bundle already contains signing output")
    archive, host_report = ASSEMBLER.assemble(unsigned, host_signature, public_key)
    if host_report["manifestSHA256"] != host.get("manifestSHA256") or host_report["version"] != version:
        raise ValueError("the host payload is not the one recorded in the build manifest")
    files[signed_name] = archive
    files[PUBLIC_KEY_NAME] = public_key
    report = {"schema": "ReleaseSigningV1", "version": version, "sourceRevision": manifest["sourceRevision"],
              "buildManifestSHA256": hashlib.sha256(files["build-manifest.json"]).hexdigest(),
              "packagerSHA256SUMS": hashlib.sha256(sums).hexdigest(),
              "publicKeySHA256": hashlib.sha256(public_key).hexdigest(),
              "hostRelease": {"archive": signed_name, "replaces": unsigned_name, **host_report},
              "sha256sumsSignature": "SHA256SUMS.sig", "algorithm": "ECDSA_P256_SHA256_DER", "published": False}
    files[SIGNING_REPORT] = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    return files, report


def attach(release, public_key, signature):
    """Verify SHA256SUMS (and every file it lists) and return the checked signature."""
    public_key = PACKAGE.release_public_key(public_key)
    sums = (release / "SHA256SUMS").read_bytes()
    listed = read_sums(sums)
    if PUBLIC_KEY_NAME not in listed or SIGNING_REPORT not in listed:
        raise ValueError("not a finalized release directory")
    read_directory(release, {**listed, "SHA256SUMS": hashlib.sha256(sums).hexdigest()})
    if (release / PUBLIC_KEY_NAME).read_bytes() != public_key:
        raise ValueError("the release directory holds a different public key")
    if not 8 <= len(signature) <= 72 or signature[0] != 0x30:
        raise ValueError("signature must be one DER-encoded P-256 ECDSA signature")
    ASSEMBLER.verify_signature(sums, signature, public_key)
    return signature


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    steps = parser.add_subparsers(dest="step", required=True)
    first = steps.add_parser("assemble", help="build the final release directory from a packager bundle")
    first.add_argument("--bundle", required=True, type=Path, help="package-release.py output directory")
    first.add_argument("--public-key", required=True, type=Path, help="PEM P-256 release public key")
    first.add_argument("--host-signature", required=True, type=Path, help="DER signature of the host release-manifest.json")
    first.add_argument("--output", required=True, type=Path, help="new directory; existing paths are refused")
    second = steps.add_parser("attach", help="verify and store the SHA256SUMS signature")
    second.add_argument("--release", required=True, type=Path, help="directory written by assemble")
    second.add_argument("--public-key", required=True, type=Path, help="PEM P-256 release public key")
    second.add_argument("--signature", required=True, type=Path, help="DER signature of the release SHA256SUMS")
    args = parser.parse_args()
    try:
        if args.step == "assemble":
            files, report = assemble(args.bundle, args.public_key.read_bytes(), args.host_signature.read_bytes())
            args.output.mkdir(exist_ok=False)
            for name, data in files.items():
                with (args.output / name).open("xb") as handle:
                    handle.write(data)
            sums = render_sums(files)
            with (args.output / "SHA256SUMS").open("xb") as handle:
                handle.write(sums)
            print(json.dumps({**report, "SHA256SUMS": hashlib.sha256(sums).hexdigest()}, sort_keys=True))
        else:
            signature = attach(args.release, args.public_key.read_bytes(), args.signature.read_bytes())
            with (args.release / "SHA256SUMS.sig").open("xb") as handle:
                handle.write(signature)
            print(json.dumps({"SHA256SUMS.sig": hashlib.sha256(signature).hexdigest(), "verified": True}, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
