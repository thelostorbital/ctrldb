# Local distribution builds

The packaging tool builds macOS and Linux archives for `amd64` and `arm64`.
It does not sign, upload, tag, push, or publish a release. Packaging does not
establish live database acceptance.

## Development bundle

Use the exact Go version declared in `go.mod`, Python 3, and Git:

```sh
python3 scripts/package-release.py --version 0.1.1-dev --development \
  --output dist/development
```

The output directory must not already exist. The tool snapshots the repository,
verifies module-cache contents, and builds from the snapshot with CGO disabled,
trimmed source paths, and no embedded local VCS paths. It includes:

- Four platform archives containing the binary, license, command documentation,
  and [incident and recovery procedure](incident-recovery.md).
- An unsigned `linux/amd64` host payload containing `ctrldb-agent`, `ctrldb-run`,
  fixed host scripts, their checksum catalog, and canonical `HostReleaseV1`
  manifest. The bootstrap installer is a separate `linux/amd64` artifact.
- The exact source archive used to build those binaries.
- `build-manifest.json`, recording source, toolchain, targets, and build flags.
- `sbom.cdx.json`, a software bill of materials using
  [CycloneDX 1.6](https://cyclonedx.org/specification/overview/). It lists resolved
  Go modules and the standard library, not binary reachability.
- `SHA256SUMS`, covering the archives, software bill of materials, and build manifest.

The host payload deliberately contains no signature or trusted public key and
cannot be installed as produced. The installer requires a P-256 signature over
the exact manifest, supplied separately as `release-manifest.sig`, and an
independently trusted release public key. Signing, signer identity verification,
and the final signed archive remain separate release steps. Never treat a key
included alongside a payload as proof of its origin. The host release supports
only `linux/amd64`; the four operator CLI targets do not expand host support.

Development bundles are marked `development-only`. They expose only the commands
implemented in that source revision. They are not v0.1.1 release candidates.

Commands that access Google Cloud accept Cloud SDK 560.0.0, 565.0.0, and
586.0.0 with existing authentication. Pass the SDK executable and account
explicitly as documented for each command. CtrlDB does not change the global
`gcloud` account or project. Other SDK versions fail closed until their
machine-readable provider behavior is verified; see
[supported command behavior](commands.md#inspect-a-disposable-harness).

Identity, region-discovery, and enabled-service reads now also require
authorized-user Application Default Credentials
(ADC) for the same explicitly selected account. Set up ADC with
`gcloud auth application-default login` and select the same account in the login
flow; set its quota project with `gcloud auth application-default set-quota-project
PROJECT_ID`. These commands are authentication setup, not a runtime fallback.
CtrlDB reads `application_default_credentials.json` inside `CLOUDSDK_CONFIG`, or
`~/.config/gcloud` when that variable is unset. It verifies the authenticated
email, quota project and active project's numeric identity through official Go
clients before accepting evidence. Enabled-service discovery follows every page
and rejects incomplete or interrupted lists before reporting an API as disabled.
Missing or mismatched ADC stops the
read. Ambient `GOOGLE_APPLICATION_CREDENTIALS` and `GOOGLE_CLOUD_QUOTA_PROJECT`
overrides are rejected for this boundary; impersonated and service-account ADC
are not accepted by the existing human-operator workflow.

Migration is incremental: other Google Cloud operations, including guarded
identity snapshots that read an IAM deny policy, still use the pinned SDK.
The CLI selects the Go boundary before dispatch and never retries a failed Go
read through the SDK. Existing saved evidence and SDK version checks
remain in force during this transition.

## Check and install a local build

Inside the output directory:

```sh
shasum -a 256 -c SHA256SUMS
```

Checksums detect changed bytes; they do not authenticate the publisher. These
local bundles are unsigned. Inspect `build-manifest.json` before installation.
Extract the archive matching your operating system and architecture into a new
directory, then install its binary:

```sh
mkdir -p "$HOME/.local/bin"
install -m 755 ctrldb "$HOME/.local/bin/ctrldb"
"$HOME/.local/bin/ctrldb" version --json
```

Keep the previous binary when replacing an installation. Do not use a binary
rollback to bypass an operation lock or a record-schema compatibility check.
For interrupted operations, follow [the recovery precautions](commands.md#cleanup-and-interrupted-operations).

## Release candidates

Without `--development`, packaging requires a clean committed source tree, an
exact match between the requested version and the binary's reported version,
and enabled live apply. The captured source must match that commit. Those
checks deliberately reject the current development implementation as a release
candidate.

A successful candidate build is still unsigned and unpublished. A public release
also requires completed acceptance checks, authenticated signatures, independently
verifiable provenance, and publication approval. Local build metadata is not a
Sigstore signature or a SLSA attestation.
