# Local distribution builds

The packaging tool builds macOS and Linux archives for `amd64` and `arm64`.
It does not sign, upload, tag, push, or publish a release. Packaging does not
establish live database acceptance.

## Development bundle

Use the exact Go version declared in `go.mod`, Python 3, and Git. The
requested version must equal the one the source reports (`ctrldb version`), so
development bundles are built only from development source, whose version ends
in `-dev`:

```sh
python3 scripts/package-release.py --version 0.1.1-dev --development \
  --output dist/development
```

The output directory must not already exist. The tool snapshots the repository,
verifies module-cache contents, and builds from the snapshot with CGO disabled,
trimmed source paths, and no embedded local VCS paths. It includes:

- Four platform archives containing the binary, license, `NOTICE`, command
  documentation, [incident and recovery procedure](incident-recovery.md), and
  `THIRD_PARTY_NOTICES.txt`.
- `THIRD_PARTY_NOTICES.txt`, the license and notice files of the Go standard
  library and of every Go module linked into any shipped binary (CLI and host
  commands). A linked module without a license file stops the build.
- An unsigned `linux/amd64` host payload containing `ctrldb-agent`, `ctrldb-run`,
  fixed host scripts, their checksum catalog, and canonical `HostReleaseV1`
  manifest. The bootstrap installer is a separate `linux/amd64` artifact.
- The exact source archive used to build those binaries.
- `build-manifest.json`, recording source, toolchain, targets, and build flags.
- `sbom.cdx.json`, a software bill of materials using
  [CycloneDX 1.6](https://cyclonedx.org/specification/overview/). It lists resolved
  Go modules and the standard library, not binary reachability.
- `SHA256SUMS`, covering the archives, software bill of materials, notices and
  build manifest.

The host payload deliberately contains no signature or trusted public key and
cannot be installed as produced. The installer requires a P-256 signature over
the exact manifest, supplied separately as `release-manifest.sig`, and an
independently trusted release public key. Never treat a key included alongside
a payload as proof of its origin. The host release supports only `linux/amd64`;
the four operator CLI targets do not expand host support.

`ctrldb-agent`, `ctrldb-run` and `ctrldb-bootstrap` refuse to run unless the
release public key and version were embedded when they were built. Pass the
PEM P-256 release public key with `--release-public-key PATH`; the packager
embeds those exact bytes and the requested version, and records the key's
SHA-256 in `build-manifest.json`. Without it, the host commands are built
unconfigured and only useful for size and build checks. The release key must
therefore exist before the build that is later signed.

Default CLI builds refuse live cloud mutations. `--live-apply` stamps the
separately approved live-apply authorization into the four CLI binaries; the
packager checks that the built CLI reports the same state.

Development bundles are marked `development-only`. They expose only the commands
implemented in that source revision. They are not v0.1.1 release candidates.

## Google Cloud access

The `ctrldb` CLI makes every Google Cloud API call through the official Google
Go client libraries. It does not run `gcloud` API commands or Cloud SDK Python
programs, so the operator machine needs no separate Python installation for
API calls. Two operator-side requirements remain.

**Application Default Credentials (ADC).** Every API call acts through one
authorized-user ADC file: `application_default_credentials.json` inside
`CLOUDSDK_CONFIG`, or inside `~/.config/gcloud` when that variable is unset.
No flag selects another file, and a relative `CLOUDSDK_CONFIG` is refused.
Create the file for the same account you pass with `--account`, choosing that
account in the browser sign-in, and set its quota project to the manifest's
project:

```sh
gcloud auth application-default login
gcloud auth application-default set-quota-project PROJECT_ID
```

You run these setup commands yourself; CtrlDB never runs them and never falls
back to them. CtrlDB accepts the file only when its type is `authorized_user`,
its `quota_project_id` equals the selected project, any `account` field equals
`--account`, any `universe_domain` is `googleapis.com`, and it has no other
fields. Before relying on it, CtrlDB confirms through official API reads that
the authenticated email is the verified `--account` and that the project is
`ACTIVE` with the expected numeric ID. Service-account, impersonated and other
credential types are refused. `GOOGLE_APPLICATION_CREDENTIALS` and
`GOOGLE_CLOUD_QUOTA_PROJECT` must be unset. Because the quota project must
match, run `set-quota-project` again before working in another project.

**A pinned Google Cloud CLI for the IAP tunnel.** Every command that reaches
Google Cloud takes `--gcloud`: an absolute path to an executable named
`gcloud`. `PATH` lookup is not permitted; symbolic links are resolved. Only
commands that open an SSH session to the database VM run it, as
`gcloud compute start-iap-tunnel`. Commands that never open a tunnel do not
run `gcloud` at all: the installation need not exist and its version does not
matter. A command that opens a tunnel runs `gcloud info` locally to pin that
installation (the resolved executable, its installation root and the Python
interpreter it reports) and accepts only Google Cloud CLI 560.0.0, 565.0.0
and 586.0.0, running on Python 3.10 or later. gcloud keeps its own Python
inside `CLOUDSDK_CONFIG`, so a second configuration directory can fall back to
an older system one. CtrlDB runs this check first, before it writes any record, takes the
environment lock, signs an SSH certificate or changes anything in Google
Cloud, and again immediately before each tunnel starts. A missing, changed or
unsupported installation stops the command at the first check with nothing to
clean up, or stops the tunnel before it starts. The tunnel uses gcloud's own
stored sign-in for `--account` (`gcloud auth login ACCOUNT --no-activate`),
not the ADC file.

CtrlDB does not change the global `gcloud` account or project. Each API method
dispatches once through its Go client; a failed call is never retried through
`gcloud`. Enabled-service discovery follows every page and rejects incomplete
or interrupted lists before reporting an API as disabled.

The Cloud Run wipe job (`ctrldb-wipe`) is separate. Its image contains no
Google Cloud CLI; it acts only as the job's attached service account through
the metadata server and refuses an ADC file.

### Troubleshooting access

Error wording depends on the command; look for these parts:

- `--gcloud must be an absolute path`: pass the full path to `gcloud`.
- `read client: gcp read failed (invalid): process boundary`: the `--gcloud`
  path is not a clean absolute path or is not named `gcloud`.
- `read client: gcp read failed (invalid): Google credentials selection`:
  `CLOUDSDK_CONFIG` is set to a relative path.
- `IdentitySnapshotV2` or `GoogleProjectIdentityV1` with kind `identity`:
  Google answered, but not for the selected identity. Check that the ADC file
  exists for `--account`, that its quota project is the manifest's project,
  that `GOOGLE_APPLICATION_CREDENTIALS` and `GOOGLE_CLOUD_QUOTA_PROJECT` are
  unset, and that the project is active and visible to that account. A refresh
  rejected because Google requires sign-in again also appears here; rerun the
  ADC setup above for the same account.
- The same sources with kind `process`: the identity check did not complete
  because of a network failure, a timeout or cancellation. Retry when the
  connection is stable.
- `local gcloud installation needed for the IAP tunnel is missing,
  unsupported or not the configured one`, or a tunnel that fails before it
  starts: the `gcloud info` pin check failed or reported an unsupported
  version, or the installation root or Python interpreter it reports is
  missing or does not contain the selected executable. Check
  `gcloud --version` with the same path. When the message names the local
  gcloud check, the command stopped before any record, lock or change.
- `IAP controller stream failed; preserve remote operation state`: the tunnel
  failed during a VM session. Do not rerun the command; follow the
  [incident procedure](incident-recovery.md), which includes restoring the
  tunnel's gcloud sign-in.

### Transport exceptions and known limitations

Only two uses of the Google Cloud CLI remain, both approved on 28 Oct 2026:

1. **IAP TCP tunnel.** `gcloud compute start-iap-tunnel INSTANCE 22
    --listen-on-stdin` carries CtrlDB's SSH session to the VM, because the Go
    client libraries cover the IAP management API but not the IAP TCP data
    stream. CtrlDB opens only port 22 and passes explicit `--account`,
    `--project` and `--zone`. Each tunnel ends when its SSH access expires
    (which must be within 30 minutes of opening) or on cancellation, which
    stops its whole process group. The tunnel's diagnostic output is discarded,
    never stored. The SSH layer above it still checks host-key trust and VM
    custody. The local `gcloud info` pin check, run when a tunnel command
    starts and again immediately before each tunnel starts, verifies the
    installation that runs it.
2. **ADC sign-in.** `gcloud auth application-default login` creates the ADC
    file. It is a setup step you run; CtrlDB does not export or store tokens.

Known limitations:

- The supported Google Cloud CLI versions above apply only to commands that
  open an IAP tunnel. Updating the CLI to another version stops those commands
  at their start, before any record or change, until that version is
  supported; other commands are unaffected.
- One ADC file serves one quota project at a time.
- When Google requires you to sign in again, the ADC refresh or the tunnel fails
  and the command stops; it does not prompt. See
  [operator sign-in expiry](incident-recovery.md#operator-sign-in-expires-during-an-operation).
- On the VM, data-volume preparation and filesystem growth run a fixed set of
  system tools (`mkfs.xfs`, `wipefs`, `udevadm`, `mount`, `systemctl`) at
  absolute paths with fixed arguments, from the installed Go `ctrldb-agent`
  (approved 1 Dec 2026). They call no Google API; see
  [programs that run on the VM](host-bootstrap.md#programs-that-run-on-the-vm).
- `CTRLDB_PROVIDER_TRACE` records every official-client HTTP request without
  bodies, but not the IAP tunnel's traffic; see
  [harness inspection](commands.md#inspect-a-disposable-harness).

## Sign and assemble a release

The release key is a non-exportable Cloud KMS key (ECDSA P-256 over SHA-256).
Its public key is committed as `release/ctrldb-release-public.pem`, SHA-256
`3a7817306fc2d7d172faba4d7df754ea6021e4dc7475552082e8084b3536fea5`, and
release candidates embed it in the host commands. Publish this SHA-256 through
a channel independent of the release files. Signing happens after packaging,
with a key the packager never sees, and produces two DER signatures:

1. Extract `release-manifest.json` from
    `ctrldb_<version>_host_linux_amd64_unsigned.tar.gz` and sign its exact
    bytes as `release-manifest.sig`, for example (key ring `ctrldb-release`,
    location `global`, key `release-p256`, version 1):

    ```sh
    gcloud kms asymmetric-sign --digest-algorithm sha256 \
      --version 1 --key release-p256 --keyring ctrldb-release \
      --location global --input-file release-manifest.json \
      --signature-file release-manifest.sig
    ```

2. Build the release directory:

    ```sh
    python3 scripts/finalize-release.py assemble --bundle BUNDLE \
      --public-key release/ctrldb-release-public.pem \
      --host-signature release-manifest.sig --output RELEASE
    ```

    It checks the bundle against its `SHA256SUMS`, accepts only a clean release
    candidate whose host commands embed this key, verifies the host signature
    with OpenSSL, and writes `ctrldb_<version>_host_linux_amd64.tar` (the
    uncompressed, sorted archive that `ctrldb-bootstrap` and
    `provision plan --host-release` read) in place of the unsigned payload.
    It adds `ctrldb-release-public.pem`, `release-signing.json` and a new
    `SHA256SUMS` covering every file.
3. Sign `RELEASE/SHA256SUMS` the same way as `SHA256SUMS.sig`, then store it
    after verification:

    ```sh
    python3 scripts/finalize-release.py attach --release RELEASE \
      --public-key release/ctrldb-release-public.pem --signature SHA256SUMS.sig
    ```

`scripts/assemble-host-release.py` performs step 2's host-archive part on its
own. Operators pass the public key's SHA-256 and the bootstrap binary's SHA-256
to `provision plan`.

## Check and install a local build

Inside the output directory:

```sh
shasum -a 256 -c SHA256SUMS
```

Checksums detect changed bytes; they do not authenticate the publisher. A
packager bundle is unsigned. In a signed release, first check that the
SHA-256 of `ctrldb-release-public.pem` is the published value above, then
verify the checksum file before using it:

```sh
openssl dgst -sha256 -verify ctrldb-release-public.pem \
  -signature SHA256SUMS.sig SHA256SUMS
```

Inspect `build-manifest.json` and `release-signing.json` before installation.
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

### Rollback limits

Replacing the binary does not roll back anything in Google Cloud:

- Provider changes are dispatched once and never replayed, except that the
  create-only, content-addressed bootstrap executable upload is resent after an
  attempt stalls (see [host bootstrap](host-bootstrap.md)). An older binary
  cannot undo them, and an unknown outcome stays unresolved until fresh
  provider evidence shows what happened.
- There is no command to resume or take over an interrupted operation. Preserve
  its records and follow the [incident procedure](incident-recovery.md); do not
  rerun apply or renew approvals to make a new invocation pass.
- CtrlDB deletes only resources it recorded creating, by numeric identity,
  for example through the reviewed
  [teardown of a disposable deployment](commands.md#delete-a-disposable-deployment).
  Name-only deletion is not supported.
- Some changes cannot be reversed at all: the audit bucket's retention lock and
  data-disk growth (see [disk growth](commands.md#data-disk-growth-review-consent-and-execution)).
- An older development build that still sends API calls through the Cloud SDK
  also needs that SDK's own sign-in and runtime; the ADC setup above does not
  replace them.

## Release candidates

Without `--development`, packaging requires a clean committed source tree, an
exact match between the requested version and the binary's reported version,
`--live-apply` and `--release-public-key`. The captured source must match that
commit. A development source (a `-dev` version) is never a release candidate.
For 0.1.1:

```sh
python3 scripts/package-release.py --version 0.1.1 --live-apply \
  --release-public-key release/ctrldb-release-public.pem --output dist/0.1.1
```

A successful candidate build is still unsigned and unpublished. A public release
also requires completed acceptance checks, authenticated signatures, independently
verifiable provenance, and publication approval. Local build metadata is not a
Sigstore signature or a SLSA attestation.
