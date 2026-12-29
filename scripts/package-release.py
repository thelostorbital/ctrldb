#!/usr/bin/env python3
# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Build a local, reproducible release bundle. Never sign or publish remotely."""

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zlib
from urllib.parse import quote
import tarfile
import tempfile

TARGETS = ("darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64")
ROOT = Path(__file__).resolve().parent.parent
PRIVATE_ROOTS = frozenset((".codex", ".agents", "dist"))
MODULE = "github.com/thelostorbital/ctrldb"
# DER SubjectPublicKeyInfo prefix of an uncompressed P-256 (prime256v1) public key.
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
HOST_COMMANDS = ("ctrldb-agent", "ctrldb-run", "ctrldb-bootstrap")


def command(argv, cwd=ROOT, env=None):
    result = subprocess.run(argv, cwd=cwd, env=env, check=True, capture_output=True, timeout=900)
    return result.stdout


def archive(entries, epoch):
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, data, mode in sorted(entries):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), mode, epoch
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tar.addfile(info, io.BytesIO(data))
    return output.getvalue()


def snapshot():
    # Never put untracked checkout files into an archive, even for a local
    # development build. They can contain credentials or private test evidence.
    names = command(["git", "ls-files", "-z", "--cached"])
    entries = []
    for raw in sorted(set(names.split(b"\0")) - {b""}):
        name = raw.decode("utf-8")
        relative = Path(name)
        if relative.parts and relative.parts[0].casefold() in PRIVATE_ROOTS:
            raise ValueError("private workspace files cannot enter a source archive")
        path = ROOT / name
        if not path.exists() and not path.is_symlink():
            continue  # A tracked deletion belongs to the current source snapshot.
        if path.is_symlink() or any(parent.is_symlink() for parent in path.parents if parent != ROOT and ROOT in parent.parents) or not path.is_file() or relative.is_absolute() or any(part in (".", "..") for part in relative.parts):
            raise ValueError("source snapshot requires regular, repository-relative files")
        entries.append((name, path.read_bytes(), 0o755 if path.stat().st_mode & 0o111 else 0o644))
    return entries


def module_sbom(raw, version, toolchain, source_sha):
    decoder = json.JSONDecoder()
    modules = []
    remaining = raw.decode().strip()
    while remaining:
        module, end = decoder.raw_decode(remaining)
        if module.get("Replace"):
            raise ValueError("module replacements require a separately reviewed SBOM path")
        modules.append(module)
        remaining = remaining[end:].lstrip()
    mains = [module for module in modules if module.get("Main")]
    if len(mains) != 1:
        raise ValueError("expected exactly one main module")
    def component(module, kind, component_version):
        name = module["Path"]
        purl = "pkg:golang/" + quote(name, safe="/") + "@" + quote(component_version, safe="")
        result = {"type": kind, "name": name, "version": component_version, "purl": purl, "bom-ref": purl}
        if module.get("Sum"):
            result["properties"] = [{"name": "go:module:sum", "value": module["Sum"]}]
        return result
    components = [component(module, "library", module["Version"]) for module in modules if not module.get("Main")]
    components.append({"type": "framework", "name": "Go standard library", "version": toolchain.removeprefix("go"),
                       "bom-ref": "golang-stdlib-" + toolchain})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": component(mains[0], "application", version),
                         "properties": [{"name": "ctrldb:inventory-scope", "value": "resolved Go modules and standard library; not a binary reachability assessment"},
                                        {"name": "ctrldb:source-archive-sha256", "value": source_sha}]},
            "components": sorted(components, key=lambda item: item["bom-ref"])}



def release_public_key(data):
    """Return the exact bytes of one PEM P-256 public key, the form the host installer trusts."""
    match = re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\n((?:[A-Za-z0-9+/=]{1,76}\n){1,4})-----END PUBLIC KEY-----\n", data)
    if not match:
        raise ValueError("release public key must be exactly one PEM PUBLIC KEY block")
    der = base64.b64decode(match.group(1).replace(b"\n", b""), validate=True)
    if len(der) != 91 or not der.startswith(P256_SPKI_PREFIX):
        raise ValueError("release public key must be an uncompressed P-256 key")
    return data


def linker_flags(version, live_apply=False, release_key=None):
    """-ldflags for the CLI (live_apply) or the host commands (release_key); Go ignores unknown -X names."""
    flags = ["-buildid="]
    if live_apply:
        flags.append("-X " + MODULE + "/internal/cli.liveApply=enabled")
    if release_key is not None:
        # Every host command refuses to run unless both are stamped at link time.
        flags += ["-X main.releaseKeyBase64=" + base64.b64encode(release_public_key(release_key)).decode(),
                  "-X main.releaseVersion=" + version]
    return "-ldflags=" + " ".join(flags)


NOTICE_FILE = re.compile(r"(?:LICEN[CS]E|COPYING|NOTICE|PATENTS)(?:\.(?:md|txt|rst)|-[A-Za-z0-9.-]+)?", re.IGNORECASE)


def third_party_notices(stdlib, modules):
    """Reproduce each linked module's license and notice files, as binary redistribution requires.

    stdlib is (version, directory); modules maps (path, version) to the module directory.
    """
    sections = []
    for title, directory in [("Go standard library " + stdlib[0], stdlib[1])] + \
            [(path + " " + version, directory) for (path, version), directory in sorted(modules.items())]:
        files = sorted(item for item in Path(directory).iterdir()
                       if NOTICE_FILE.fullmatch(item.name) and not item.name.endswith(".go")
                       and item.is_file() and not item.is_symlink())
        if not files:
            raise ValueError("no license file for " + title)
        for item in files:
            sections.append(b"==> " + title.encode() + b" (" + item.name.encode() + b") <==\n"
                            + item.read_bytes().rstrip(b"\n") + b"\n")
    header = (b"CtrlDB third-party notices\n\nThe license and notice files of the Go standard library and of every\n"
              b"Go module linked into the CtrlDB binaries of this release, as shipped by each module.\n\n")
    return header + b"\n".join(sections)


def linked_modules(tree, environment, builds):
    """Modules whose packages are linked into the given (GOOS/GOARCH, ./cmd/name) builds."""
    modules = {}
    template = "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{if .Replace}}\treplaced{{end}}{{end}}{{end}}"
    for target, package in builds:
        goos, goarch = target.split("/")
        listing = command(["go", "list", "-deps", "-f", template, package], cwd=tree, env=dict(environment, GOOS=goos, GOARCH=goarch))
        for line in filter(None, listing.decode().splitlines()):
            fields = line.split("\t")
            if len(fields) != 3 or not fields[2]:
                raise ValueError("linked module is replaced or not in the module cache: " + fields[0])
            modules[(fields[0], fields[1])] = fields[2]
    return modules


def host_release_entries(version, binaries, scripts):
    """Prepare the exact unsigned HostReleaseV1 payload; never invent trust."""
    if not re.fullmatch(r"0\.[1-9][0-9]?\.([1-9]|10)(-dev)?", version):
        raise ValueError("unsupported host release version")
    if set(binaries) != {"ctrldb-agent", "ctrldb-run"}:
        raise ValueError("host release requires agent and runner")
    if set(scripts) != {"mdb-rs-init.js", "mdb-root-init.js", "mdb-pbm-init.js"}:
        raise ValueError("host release requires the fixed script catalog")
    payload = [(name, data, 0o750) for name, data in binaries.items()]
    payload += [("scripts/" + name, data, 0o640) for name, data in scripts.items()]
    if any(not isinstance(data, bytes) or not data for _, data, _ in payload):
        raise ValueError("empty or invalid host payload")
    checksums = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n"
                        for name, data, _ in sorted(payload)).encode()
    payload.append(("AGENT-CHECKSUMS.txt", checksums, 0o640))
    if sum(len(data) for _, data, _ in payload) > 128 << 20:
        raise ValueError("host payload exceeds installer limit")
    # Field and file order match encoding/json for hostinstall.Manifest exactly.
    manifest = {"schema": "HostReleaseV1", "version": version, "platform": "linux/amd64",
                "files": [{"name": name, "sha256": hashlib.sha256(data).hexdigest(), "mode": mode}
                          for name, data, mode in sorted(payload)]}
    encoded = json.dumps(manifest, separators=(",", ":")).encode()
    return sorted(payload + [("release-manifest.json", encoded, 0o640)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="exact version reported by the source binary")
    parser.add_argument("--output", required=True, type=Path, help="new output directory; existing paths are refused")
    parser.add_argument("--development", action="store_true", help="allow an explicitly -dev build; never a release candidate")
    parser.add_argument("--live-apply", action="store_true", help="stamp the separately approved live-apply authorization into the CLI")
    parser.add_argument("--release-public-key", type=Path, help="PEM P-256 release public key embedded in the host commands")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-dev)?", args.version):
        parser.error("version must be numeric major.minor.patch with optional -dev")
    if args.development != args.version.endswith("-dev"):
        parser.error("development bundles require both --development and a -dev version")
    if not args.development and not (args.live_apply and args.release_public_key):
        parser.error("release candidates require --live-apply and --release-public-key")
    release_key = None
    if args.release_public_key:
        try:
            release_key = release_public_key(args.release_public_key.read_bytes())
        except (OSError, ValueError) as error:
            parser.error(str(error))
    cli_flags = linker_flags(args.version, live_apply=args.live_apply)
    host_flags = linker_flags(args.version, release_key=release_key)
    output = args.output.resolve()
    if output.exists():
        parser.error("output already exists; choose a new directory")
    revision = command(["git", "rev-parse", "HEAD"]).decode().strip()
    dirty = bool(command(["git", "status", "--porcelain", "--untracked-files=all"]))
    if dirty and not args.development:
        parser.error("release candidates require a clean, committed source tree")
    epoch = int(command(["git", "show", "-s", "--format=%ct", "HEAD"]))
    entries = snapshot()
    if not args.development:
        committed = []
        with tarfile.open(fileobj=io.BytesIO(command(["git", "archive", "--format=tar", revision])), mode="r:") as tree_archive:
            for member in tree_archive:
                if member.isdir():
                    continue
                if not member.isfile():
                    parser.error("release source contains a non-regular file")
                with tree_archive.extractfile(member) as content:
                    committed.append((member.name, content.read(), 0o755 if member.mode & 0o111 else 0o644))
        if sorted(entries) != sorted(committed):
            parser.error("source changed after the clean-tree check")
    source = archive(entries, epoch)
    source_sha = hashlib.sha256(source).hexdigest()
    environment = dict(os.environ, CGO_ENABLED="0", GOWORK="off", GOTOOLCHAIN="local", GOENV="off", GOMAXPROCS="2", SOURCE_DATE_EPOCH=str(epoch))
    for key in ("GOFLAGS", "GOOS", "GOARCH", "GOEXPERIMENT", "GOAMD64", "GOARM64", "GOARM", "GO386", "GOFIPS140", "GODEBUG"):
        environment.pop(key, None)
    expected_go = re.search(r"^go ([0-9.]+)$", next(data.decode() for name, data, _ in entries if name == "go.mod"), re.MULTILINE).group(1)
    actual_go = command(["go", "env", "GOVERSION"], env=environment).decode().strip()
    if actual_go != "go" + expected_go:
        parser.error("the exact go.mod toolchain is required")
    artifacts = {}
    with tempfile.TemporaryDirectory(prefix="ctrldb-package-") as temporary:
        tree = Path(temporary) / "source"
        tree.mkdir()
        for name, data, mode in entries:
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
        command(["go", "mod", "verify"], cwd=tree, env=environment)
        sbom = module_sbom(command(["go", "list", "-m", "-json", "all"], cwd=tree, env=environment), args.version, actual_go, source_sha)
        version = json.loads(command(["go", "run", cli_flags, "./cmd/ctrldb", "version", "--json"], cwd=tree, env=environment))
        if version.get("schema") != "VersionV1" or version.get("version") != args.version:
            parser.error("requested version does not match the source binary")
        if version.get("liveApply") is not args.live_apply:
            parser.error("the source binary's live-apply state does not match --live-apply")
        goroot = command(["go", "env", "GOROOT"], env=environment).decode().strip()
        builds = [(target, "./cmd/ctrldb") for target in TARGETS] + [("linux/amd64", "./cmd/" + name) for name in HOST_COMMANDS]
        notices = third_party_notices((actual_go, goroot), linked_modules(tree, environment, builds))
        for target in TARGETS:
            goos, goarch = target.split("/")
            binary = Path(temporary) / ("ctrldb-" + goos + "-" + goarch)
            command(["go", "build", "-p=1", "-trimpath", "-buildvcs=false", cli_flags, "-o", str(binary), "./cmd/ctrldb"],
                    cwd=tree, env=dict(environment, GOOS=goos, GOARCH=goarch))
            members = [("ctrldb", binary.read_bytes(), 0o755)]
            for name in ("LICENSE", "NOTICE", "README.md", "docs/commands.md", "docs/distribution.md", "docs/incident-recovery.md"):
                members.append((name, (tree / name).read_bytes(), 0o644))
            members.append(("THIRD_PARTY_NOTICES.txt", notices, 0o644))
            artifacts[f"ctrldb_{args.version}_{goos}_{goarch}.tar.gz"] = archive(members, epoch)
        host_binaries = {}
        for name in HOST_COMMANDS:
            binary = Path(temporary) / name
            command(["go", "build", "-p=1", "-trimpath", "-buildvcs=false", host_flags, "-o", str(binary), "./cmd/" + name],
                    cwd=tree, env=dict(environment, GOOS="linux", GOARCH="amd64"))
            data = binary.read_bytes()
            if release_key is not None and base64.b64encode(release_key) not in data:
                parser.error(name + " was built without the release key; a linker variable may have changed")
            if name == "ctrldb-bootstrap":
                artifacts[f"ctrldb-bootstrap_{args.version}_linux_amd64"] = data
            else:
                host_binaries[name] = data
        fixed_scripts = {name: (tree / "internal/hostcatalog/scripts" / name).read_bytes()
                         for name in ("mdb-rs-init.js", "mdb-root-init.js", "mdb-pbm-init.js")}
        host_entries = host_release_entries(args.version, host_binaries, fixed_scripts)
        artifacts[f"ctrldb_{args.version}_host_linux_amd64_unsigned.tar.gz"] = archive(host_entries, epoch)
    artifacts[f"ctrldb_{args.version}_source.tar.gz"] = source
    artifacts["sbom.cdx.json"] = (json.dumps(sbom, sort_keys=True, indent=2) + "\n").encode()
    # Also covers the host payload and bootstrap, whose fixed file catalogs cannot carry it.
    artifacts["THIRD_PARTY_NOTICES.txt"] = notices
    manifest = {"schema": "LocalBuildManifestV1", "version": args.version,
                "classification": "development-only" if args.development else "unsigned-release-candidate",
                "sourceRevision": revision, "sourceModified": dirty, "sourceArchiveSHA256": source_sha,
                "sourceIncludesUntracked": False,
                "hostRelease": {"platform": "linux/amd64", "classification": "unsigned-host-payload",
                                "manifestSHA256": hashlib.sha256(next(data for name, data, _ in host_entries if name == "release-manifest.json")).hexdigest(),
                                "signatureIncluded": False, "installable": False,
                                "releaseKeyEmbedded": release_key is not None,
                                "releaseKeySHA256": hashlib.sha256(release_key).hexdigest() if release_key else None},
                "liveApply": args.live_apply,
                "goVersion": actual_go, "pythonVersion": sys.version.split()[0], "zlibVersion": zlib.ZLIB_VERSION, "sourceDateEpoch": epoch, "targets": list(TARGETS),
                "buildFlags": ["-p=1", "-trimpath", "-buildvcs=false", "-ldflags=-buildid="],
                "linkerVariables": {"ctrldb": [MODULE + "/internal/cli.liveApply"] if args.live_apply else [],
                                    "host": ["main.releaseKeyBase64", "main.releaseVersion"] if release_key else []},
                "cgoEnabled": False, "signatures": "not-created", "provenance": "local-build-metadata-only",
                "publication": "not-authorized-by-this-tool", "liveAcceptance": "not-established-by-packaging"}
    artifacts["build-manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    checksums = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n" for name, data in sorted(artifacts.items()))
    output.mkdir(parents=True, exist_ok=False)
    for name, data in artifacts.items():
        with (output / name).open("xb") as handle:
            handle.write(data)
    with (output / "SHA256SUMS").open("x") as handle:
        handle.write(checksums)
    print(f"Prepared {manifest['classification']} bundle at {output}; unsigned and unpublished.")


if __name__ == "__main__":
    main()
