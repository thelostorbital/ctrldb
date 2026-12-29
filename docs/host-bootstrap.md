# Host bootstrap verification

The controller validates the installer executable hash and signed release
archive locally before requesting login credentials. Installation validates
those exact bytes again before recording intent or opening an SSH session.
The executable hash and release key require independent trusted provenance.

Installation requires an approved original VM, a pinned host key, scoped
credentials, and continuous environment ownership. Artifact verification alone
does not authorize installation or enable CLI apply.

## Admission setup deadline

After enrollment, both peers allow at most two minutes for the initial admission
handshake, bounded by the original request expiry and parent cancellation.
This permits serialized provider ownership renewal and exact readback to finish.
The waiting period grants no host authority: approval, continuous ownership,
provider evidence and the signed admission must still be current at dispatch and
native claim acquisition. Expired evidence is rejected even if setup time remains.
After admission, signed ownership expiry controls the stream; the setup window
does not extend an existing claim or permit initialization without admission.

The controller schedules the next ownership renewal earlier when the previous
exchange consumed much of the remaining signed window. Every renewal still
requires fresh authority and must finish before the previous proof expires.
If provider latency prevents that, the stream closes and the claim remains
available for investigation; the controller does not resume the failed session.

## Existing stack refusal

After verifying the archive and request, the installer refuses any existing
stack entry. It emits canonical `BootstrapRefusalV1` JSON and exits nonzero.
The response includes `reason: existing-stack`, the operation, stack, release
digest, recording time, and original expiry. It creates no new installation
intent or result and does not replace the existing stack.

The transport returns this report separately from an installation receipt and
still returns an error. Missing output, an SSH failure, malformed JSON, or a
report for another request is not proof of refusal. A refusal does not prove
that an earlier installation succeeded or authorize another attempt.
Older installers without this report remain a failed or ambiguous attempt to
the transport; they cannot pass the new live replay acceptance check.

## Disposable live acceptance

The opt-in installer test must first complete installation and independently
verify its files, modes, activation link, and original operation records.
Only then does it deliberately submit the same request once more. It requires
a scoped existing-stack refusal and an unchanged independent snapshot after
that request. It never replays an ambiguous first attempt.

Local tests and signature checks are not live Linux or GCP acceptance. Until
the disposable scenario has run successfully, installer and replay acceptance
remain unverified. The full production workflow also requires enrollment,
database readiness, terminal records, and verified resource cleanup.

## Programs that run on the VM

Every program the controller runs on the VM is Go, except one fixed loader and
the fixed first-boot startup script. That script fetches the reviewed
`ctrldb-bootstrap` executable from the control bucket object
`bootstrap/<sha256>` with the VM's own access token (retrying until the host
read grant exists), checks its SHA-256 against the plan, and runs
`ctrldb-bootstrap announce`, which writes the SSH host key record to the serial
console `/dev/ttyS3`. Compute Engine clears that console when the VM is stopped
and started, so each later boot writes the first boot's recorded line again, and
only if the VM, plan and host key are unchanged; the controller accepts repeats
of one identical line. Data-volume preparation and filesystem growth run as
`ctrldb-agent volume` and `ctrldb-agent volume-growth` from the installed
release, through `sudo`; they call `mkfs.xfs`, `wipefs`, `udevadm`, `mount` and
`systemctl` with fixed arguments and use XFS kernel calls to grow the
filesystem.

The controller uploads that object create-only. One upload attempt may take at
most 90 seconds (live uploads of the 44.7 MB executable took 2 to 18 seconds),
and an attempt that has sent less than 10 MiB after 20 seconds is abandoned:
some connections from a workstation to Cloud Storage send at only about
130 KB/s while a new connection sends at full speed. An abandoned attempt is
sent again on a new connection, at most ten attempts in all, within the
stage's own deadline. Resending cannot store a second or different object: the
name is
the executable's SHA-256, every upload requires that no object exists, and an
object that an earlier stalled attempt stored is adopted only when its size,
CRC32C and MD5 equal the reviewed executable's. Any other upload failure stops
the apply.

- **Installation (no CtrlDB file exists yet):** a fixed `/bin/sh` loader, then
  `ctrldb-bootstrap install`. Pinning: the controller uploads `ctrldb-bootstrap`
  over stdin. The loader reads exactly its size into a private file in a new
  `0700` directory under `/tmp`, removes the directory, checks the SHA-256
  against the reviewed bootstrap digest and executes only that checked
  descriptor. The loader's own digest is recorded as `receiverSha256` in
  `HostBootstrapDispatchV1`.
- **After installation:** `<stack>/.release-<digest>/ctrldb-agent` subcommands
  `control-read`, `guest-identity`, `verify-installation`, `verify-enrollment`.
  `guest-identity` only reads; during enrollment a failed first read is
  retried once over a new tunnel and each failed attempt is recorded in the
  enrollment `guest-failures` record (live attempt 149 lost its restore target
  when this read failed with nothing recorded).
  Pinned by the release manifest digest in the path; the manifest lists the
  agent's SHA-256 and installation readback checks it. `verify-enrollment`
  only reads, over its own freshly signed read-only OS Login certificate (the
  enrollment certificate, at most five minutes long, can expire during
  dispatch at live latency, as in live attempt 146); when its first run fails,
  the controller reconnects once over a
  new tunnel and records each failed attempt (connection, or verification with
  how the tunnel ended) in the enrollment readback record. Only a complete,
  exactly matching verification is accepted. Live attempt 145 lost a restore
  target to one unexplained readback failure.

`ctrldb-bootstrap install` now also receives `--project`, `--zone`,
`--instance-id` and, when the request has a control-object target,
`--control-read`. Before it reads any archive byte it arms a process stop at
the reviewed expiry, checks the project, numeric instance ID and zone through
the official metadata client, and performs the control-object read itself,
because no installed agent exists yet. After installation, the control-object
read is the installed agent's `control-read` prefix before the fixed command,
run with `sudo -n`. Both read only fixed link-local metadata, the attached
service account's token and the exact control bucket and lock object, write
nothing, never retry and print only fixed diagnostics.

The loader uses only `dash` and GNU coreutils by absolute path, contains no
interpolated value and no single quote, and is checked byte-for-byte in tests.
It calls no API.

## Independent installation verification

`hosttransport.VerifyBootstrapInstallation` opens a separate, pinned SSH session
on a caller-supplied connection to the original VM. It runs the installed
agent's read-only `verify-installation` with its compiled release key to check
the reviewed release manifest, public key, signature, payload
hashes, file modes, activation symlink and original operation intent/result.
It accepts the release key/signature hashes and expected file count from
independently verified release artifacts. The result is bounded, canonical and
checked against those values; failed SSH exit, timeout, cancellation, mismatched
files or malformed output return no verification evidence.

This check does not acquire cloud ownership, prove the connection's provider
incarnation, establish database readiness or authorize installation retry. The
caller must freshly verify original VM custody before opening the connection,
retain environment ownership, and durably record the returned observation.
File reads are observations, not an atomic filesystem snapshot. The live
installer test uses this same transport check before testing replay refusal.

## Engine boot enablement boundary

The internal systemd adapter can enable the original running engine for boot
using one persistent `EnableUnitFiles` call with replacement disabled. It
requires explicit handoff authority and durable intent, records the dispatch
outcome even after cancellation, and independently checks the exact boot link,
unit bytes, manager identity and both original running invocations. It refuses
existing links, unsafe directories, drift, and repeated or concurrent attempts.
An ambiguous result preserves effects; the adapter never retries or disables
units to compensate.

Activation does **not** use that path. The engine stays disabled. Instead the
same single boot-transition attempt installs a verified boot guard and the
health, backup and application grace timers (see [host
automation](host-automation.md)): at boot the guard runs one `boot-start`
invocation. It verifies the complete original activation, released cloud
ownership, absence of maintenance fences, signed configuration, disk, release,
runtime, original resources and TLS. It retains those checks and the shared
automation gate through native systemd reference and start calls, then requires
MongoDB and PBM health. Each step has a durable per-boot journal; an interrupted
or ambiguous prior boot refuses another automatic start. Container restart
policy alone is not relied on. Disposable reboot acceptance is still required.

The request and reply follow the
[systemd v255 Manager API](https://github.com/systemd/systemd/blob/v255/man/org.freedesktop.systemd1.xml).

### Original VM and disk observations

The native host identity reader compares the approved VM ID and both original
zonal disk IDs with fresh Compute Engine responses. It checks the exact two
writable SCSI attachments, exclusive disk users, and the attached service
account. Disk reads are bracketed by instance reads and fixed link-local guest
metadata checks. Missing permission, malformed output, a replacement resource,
or identity drift produces no observation. Filesystem UUID and device name
alone are insufficient evidence of the original cloud disk.

This read-only dependency requires `compute.instances.get` on the exact VM and
`compute.disks.get` on its two disks for the attached host account. Provisioning
of those narrowly scoped read grants and connection to the boot guard remain
pending. The observation does not authorize startup or deletion, establish an
atomic provider snapshot, or replace mounted-volume and configuration checks.
The host uses its attached identity; it does not use workstation credentials.

### Signed normal-operation configuration

A separate `HostBootAuthorizationV1` signature binds the original resources,
layout, filesystem UUID, release/runtime identities, and a fixed set of host
configuration file digests. It also binds the operation, original claim,
protection evidence and completion evidence. Its initial activation window is
at most 30 seconds. Keeping an already activated database configuration across
reboots does not extend or resume the installation approval.

The verifier requires the independently enrolled controller key and canonical
bytes. It refuses unsupported layouts, altered compiled engine settings, extra
file paths, and inconsistent CA digests. The native file checker reads the
fixed files twice, enforcing exact owners/modes, content hashes, the visible
stack directory and unchanged file identities. It never repairs files or
returns secret content.

These checks remain prerequisites, not a completed startup guard. Boot startup
still requires a verified durable activation record, current operation and
revocation fences, original cloud resources and mounted volume, trusted
release/runtime files, and current TLS validity. Production issuance,
activation and service integration remain pending. An expired activation
window cannot authorize installation of a retained grant later.

### Read-only host prerequisites

`SignedBootAuthorization.InspectHost` combines the native root Linux AMD64
checks for the signed fixed files, installed release, pinned runtime, kernel,
original VM and disk identities, mounted volume, metadata network identity,
and current TLS material. The signed configuration also binds the private
address, replica-set name, member DNS name, and compiled MongoDB configuration.
TLS parsing uses bytes whose hashes match that configuration; expired or
mismatched certificates and invalid replica keys produce no observation.
The bounded observation expires no later than the resource observation or
certificate expiry. Checks revalidate local runtime, volume and file identity;
they do not constitute an atomic snapshot.

A runtime executable (on disk, or the one a daemon process runs) is hashed in
full the first time it is checked. A later check of the same observation
reuses that hash only when the file's device, inode, link count, mode, owner,
size, modification time and change time are all exactly as they were before
and after the matching hash, and its change time was at least one second older
than that hash; any difference hashes it again. Linux updates the change time
on every write, truncation, mode, owner or link change, and only a privileged
writer can set it back. Such a writer could equally alter the running daemon,
so the reuse does not weaken what the check proves. Without the reuse, each
check of both daemons hashed about 560 MB, about 2.6 seconds on a CPU without
SHA instructions. In live attempt 129, the backup storage check, which
repeats those checks, ran past its 20-second limit.

This composition performs no writes, mounting or service startup. The separate
activation path installs the signed boot authorization and automation units
under the original controller session after its protection checks.
Metadata network checks do not prove firewall policy or absence of public
exposure. Native composite execution and disposable-GCP reboot acceptance
remain unverified.

The installed agent exposes these checks through the read-only diagnostic
`ctrldb-agent inspect-boot --stack /opt/ctrldb --session-key-sha256 <enrolled-key-digest>`.
Supply the digest from independently authenticated enrollment history. The
command accepts no replacement key or authorization path. It reads the fixed
protected `host.boot.authorization.json` and `.sig` files, the enrolled key,
both enrollment records, original operation input and original claim. It
checks canonical signatures and bindings, then rechecks the original file
identities after host inspection. Missing, partial or changed records fail.
Historical enrollment/admission validation establishes provenance only; it
cannot renew installation approval, clear a claim, or permit startup.

The diagnostic emits `HostBootPrerequisitesV1` JSON on success. It is not a
systemd startup guard and must not be used as one. Successful provisioning
activation writes the boot authorization files required by this diagnostic;
initialization alone does not. Provisioning performs terminal closure after
activation, monitoring, DR configuration and application-firewall creation.

### Database health diagnostic

`ctrldb-agent inspect-health --stack /opt/ctrldb --session-key-sha256 <enrolled-key-digest>`
uses the same enrollment and release trust as `inspect-boot`. It verifies the
original host resources and signed files before and after bounded TLS loopback
reads. The installed PBM credential is accepted only from the exact canonical
agent configuration; the command accepts no connection URI or password argument.

Both boot and health reports include `effectiveTLSExpiresAt`: the earlier expiry
of the verified server certificate and its CA. This is separate from the short
provider-observation freshness deadline. Health reports require unchanged signed
configuration, certificate and expiry around the database reads; expired or
changed prerequisites produce failure without a successful health report.

When prerequisites are valid, `HostDatabaseHealthV1` JSON reports MongoDB primary
availability, PBM-agent availability, PBM-reported storage reachability and
`pbmStorageConfigured` separately. The configuration check compares the current
PBM storage destination, PITR settings and backup settings to the enrolled
manifest. Two native reads must retain the same configuration document and epoch
around the heartbeat probes. A reachable but differently configured destination
does not pass this check. A false value includes unknown or unavailable state.
The command exits nonzero if any is false; invalid prerequisites produce no
health report. Provider errors and credential values are omitted. Storage
reachability does not prove backup integrity, PITR continuity or restoration.

This diagnostic requires the installed activation records described above.
It is not a scheduled publisher or evidence of alert delivery, and its composed
live host path remains unverified.

PBM storage setup uses seven ordered commands: `admit`, `intent`, `insert`,
`readback`, `verify`, `record`, and `seal`. Each `HostPBMStorageStepProtectionV1`
permit binds fresh provider evidence to the original request, controller key,
expected step, and exact preceding receipt. Only `insert` can attempt creation,
once. Each step retains its own observation-based expiry; later authority cannot
renew an earlier step or retry an uncertain write. The controller journals and
verifies each `HostPBMStorageStepV1` result before advancing. Access, backup and
restore remain blocked until the full chain is sealed. The final normalized
`HostPBMStorageV1` receipt retains the `record` step's protection digest and
actual database observation, even when sealing happens later. Restore history
verification requires all seven signed steps and their retained copy-bucket
observations.

Failed step reports may include an optional `failureStage`. It identifies a fixed
host or database check; it never contains provider error text or credentials.
Unknown stages and stages attached to successful reports are rejected. A failed
report can be preserved before an insert receipt exists, including a late insert
acknowledgement, but does not prove that no mutation occurred and never authorizes
a retry or advances provisioning.

### Backup completion observations

The host can read the exact PBM backup name and operation ID through its fixed
TLS loopback connection. It accepts only two consistent majority observations
of a completed full logical backup for the pinned single-member stack and
configured GCS destination. It rejects partial backups, profiles, incompatible
versions, failed or incomplete members, changed metadata and conflicting
identities. The projection excludes stored credentials. The metadata shape
follows [PBM v2.15.0](https://github.com/percona/percona-backup-mongodb/blob/v2.15.0/pbm/backup/types.go).

`InitializedHost.ObserveBackup` brackets this read with checks of the original
PBM process, claim, protected inputs and exact storage-insert receipt. The
caller must supply the backup operation ID from its original dispatch record.
The host independently checks that retained record, its original file identity,
claim and exact command bytes before and after observing metadata.
This is PBM-reported completion only: stored object integrity, DR copies,
PITR continuity and successful restoration require separate checks. Backup
provider-backed authorization is integrated into the provisioning host session,
with terminal closure performed by the controller afterward. This observer has
not yet passed live GCP acceptance.

The database adapter can dispatch one fixed full logical-backup command under
an operation authority. It allocates and records the command ID and exact bytes
before insertion, checks for conflicting commands and existing backup metadata,
and requires fresh revalidation before its majority-acknowledged insert.
PBM [deduplicates commands by type and whole-second timestamp](https://github.com/percona/percona-backup-mongodb/blob/v2.15.0/pbm/ctrl/recv.go),
so same-second or future backup commands are explicit conflicts. The adapter
never adjusts an admitted timestamp to bypass a conflict or retries a request.
After dispatch, it preserves acknowledgement/readback evidence even when the
caller is canceled; an uncertain outcome stays uncertain.

The provisioning controller supplies provider verification and installs the
signed automation configuration during activation. It must prove current
process custody, exclusive operation ownership, storage protection,
deletion/overwrite denial, budget and absence of conflicting work.
A test authority or saved configuration
is insufficient. Dispatch acknowledgement is not agent execution, backup
completion, cleanup safety or restoration proof. No live dispatch is claimed.

`InitializedHost.DispatchBackup` now supplies the concrete host authority for
that adapter. A distinct, canonical Ed25519-signed backup permit expires within
two minutes of its custody observation (the controller issues it within 20
seconds and dispatches it within 30 seconds of that observation) and binds the
original claim/container/manifest, exact storage
configuration ID/content/epoch, and controller protection and budget evidence.
The host checks its independently pinned controller key, original running PBM
process, claim, protected inputs and storage readback at each mutation gate.
The dispatch, including those checks before and after the PBM command, must
finish within 60 seconds; the controller issues the permit only when it leaves
the host at least 90 seconds. When a dispatch fails, the host log names the
failed check and, for each timed check part (claim identity, engine
revalidation, storage read and so on), how many times it ran and its total
milliseconds; it contains no provider or database text.
Before dispatch, bounded majority reads reject existing PBM operation locks
except the exact current single-member PITR worker. Stale or foreign locks
are refused and never removed. These observations require continuous exclusive
operation ownership; they do not acquire a PBM lock.
A shared attempt flag and create-only records prevent copied handles from
repeating dispatch. Partial results are recorded under original claim custody
even after cancellation; a replaced claim refuses that write.

The command channel orders escrow, storage, application access (see
[application access](application-access.md)), then one backup dispatch while
ownership refreshes continue. Escrow contains five ordered commands: `root`,
`pbm`, `keyfile`, `cakey`, then `seal`. Each `HostEscrowStepProtectionV1` permit
binds fresh authority to the same claim and configuration and the preceding
`HostEscrowStepWriteV1` receipt; the four write permits also name one exact
secret parent. Each write can add at most one version. The seal checks the
original native host state without uploading a value. A failed or uncertain
step stops the sequence permanently; a later permit cannot restart it.

The controller records each successful step separately and requires provider
metadata readback before authorizing the next. Partial step receipts cannot
stand in for complete escrow, and storage remains blocked until all four
versions have been read back again after the seal. These metadata checks do not
prove credential recoverability. Both controller layers bind the backup permit to
the exact previously verified storage receipt. Report validation reconstructs
the original fixed command bytes and retains valid partial failures without
retry or ownership release. A dispatch result never certifies backup completion.

The provider issuer must establish the protections bound into each permit.
Signing arbitrary hashes does not establish provider protection or budget authority.
This native composition has not yet been verified on GCP, and does not establish
backup completion, scheduler durability, restore success or safe lock release.

### Backup writers and deletion

The phase-1 backup policy denies object deletion to every principal, including
PBM and transfer writers, on each protected bucket. Admission requires explicit
deny results for these writers; an old policy with a writer exception is refused
and is never rewritten automatically. Existing object replacement also requires
`storage.objects.delete` alongside create permission in
[Cloud Storage](https://docs.cloud.google.com/storage/docs/access-control/iam-permissions).

This prevents vendor failure cleanup or retention from deleting recovery objects
without the separate ownership and cleanup checks. Failed attempts can leave
partial objects; retain their original identities for investigation. Automatic
PBM deletion remains unavailable, and storage use is not bounded by retention
previews. Successful backup, PITR, and transfer behavior under these restrictions
still requires live verification before release.

### Backup progress observations

`InitializedHost.ObserveBackupProgress` reads the original attempted backup through
the same protected loopback connection. It reports `not-observed`, `starting`,
`running`, `dumpDone`, `done`, `error`, or `canceled`. Missing metadata does not
prove a command had no effect. A `done` status alone does not replace the stricter
completion observation, stored-object checks, or restore proof.

Reads use a bounded majority query between current host-identity checks. They
reject conflicting identities, stale active heartbeats, unsupported backup
modes, changed destinations and unknown states. They exclude credentials and
free-form provider errors. An uncertain dispatch can be observed only while its
original receipt and host custody remain valid; nothing retries, deletes, or
releases ownership.

After a successful dispatch, the host channel polls progress every five seconds
under the original claim deadline while ownership refreshes continue. It records
each observation locally before transmission. Both controller layers reject
reordered reports, changed metadata identity, regressed state, and stale reports.
The controller preserves a valid failed/canceled report before stopping. Once PBM
reports `done`, the host runs the stricter completion reader and records that
result separately. Neither event completes protection or releases ownership.
Live verification, stored-object integrity and restoration checks remain required.

The native post-backup PITR observer derives the restore point from fresh
completed-backup metadata under original dispatch custody. It brackets two
bounded majority chunk reads with unchanged backup metadata and nonregressing
server clocks. A positive report requires one finalized chunk covering the full
BSON restore timestamp, with a canonical PBM filename and positive size. Missing
chunks remain pending; gaps, conflicting chunks and changed evidence fail.
This checks indexed metadata only. Stored bytes, continuing PITR coverage,
scheduled execution and live restore acceptance still require verification.

PBM writes an `error` field on every backup and replica-set state change,
empty on success. Completed-backup metadata may carry it at either level only
as an empty string. Any message or non-string value refuses the backup. In
live attempt 130, the completion read refused a successful backup because
this field was not accepted.

After recording backup completion, the controller channel also polls the native
PITR observer every five seconds for up to the manifest's `oplogSpanMin` plus
five minutes, capped by the original ownership deadline. PBM 2.15 starts its
slicer timer when the backup completes and uploads the first chunk one full span
later, so a fixed 15-minute wait could never see the first chunk of a 15-minute
span; live attempt 131 failed that way. Pending and covering-chunk reports share
the ordered backup
journal and are persisted before transmission and acceptance. Both controller
layers require the same completed backup, configured replica, exact sequence,
and fresh timestamps. A missing chunk never becomes success when the wait ends.
A covering chunk is followed by one bounded recovery-window observation;
ownership remains held.
It does not establish post-backup slicer liveness, a full recovery window, or
permission to enable unattended scheduling or release the environment lock.

The native PITR window reader checks the indexed chain from the original
backup's restore point through its actual covered end. It reads at most 4,097
rows to detect overflow and accepts at most 4,096 chunks, with majority reads,
matching bounded counts before and after to detect byte-truncated batches,
a closed cursor and a fixed upper query boundary. Two identical observations
are bracketed by unchanged completed-backup metadata and nonregressing server
clocks. Full BSON timestamps expose gaps smaller than one second; overlapping
slices retain the furthest covered end. Duplicate IDs/files, invalid names,
future ranges, size overflow and changing/truncated results are refused.
An empty result reports zero chunks and only the base restore point. The report
includes the index digest, chunk count and byte total; it neither extends the
range to now nor proves current slicing or stored-object integrity. The controller
records this report after the covering chunk, requiring the configured replica,
unchanged original backup, fresh observation, and no regression in covered end
or total bytes. Read, validation, persistence, cancellation and stream failures
stop without retry or lock release. Live acceptance remains required.

The provider-side PITR object reader checks the recorded covering chunk against
the manifest's home bucket and prefix. It compares two exact GCS metadata reads
between checks of the original bucket's settings and project identity. Object
generation, metageneration, size, CRC32C and creation/update times must agree;
encoded, deleted, missing or changed objects are refused. PBM 2.15 records a
chunk's size before s2 compression (live attempt 132 recorded 257523 bytes for a
21783-byte object), so the stored size is only bounded: it may exceed the
recorded size by at most s2's framing overhead (one 8-byte header per 4 KiB
block, plus 64 KiB). This reads no payload:
the reported checksum is provider metadata, not verified downloaded bytes. It
also does not verify the base-backup archive, all PITR chunks or the DR copy.
Connecting these object checks to final protection acceptance remains required.

The PITR byte verifier adds an explicit maximum download size to that
observation. It streams one generation-specific Cloud Storage download through
the official Go client into CRC32C and SHA256 hashers and an s2 stream decoder,
discards payload bytes, and checks the object and bucket metadata again
afterward. The decoded length must equal PBM's recorded chunk size; this is what
binds the stored object to the host's report. Truncation, overflow, checksum
mismatch, an invalid s2 stream, a decoded length mismatch, request failure,
cancellation or changed metadata returns no verification evidence. The receipt
records both the stored size and the decoded size. VM maintenance matches the
listed chunk to the receipt's stored size and checks PITR coverage by chunk
timestamps; it never compares summed stored sizes with PBM's decoded totals. The
byte cap does not estimate transfer charges. This
verifies one object's stored bytes; full backup/DR coverage and isolated restore
acceptance remain required.

The controller can run that concrete provider verifier after the persisted host
window report while continuing its ownership refreshes. It records a separate
receipt binding the original reports, object generation, bucket descriptor and
settings, hashes, and verification interval. Cancellation, lost ownership,
invalid evidence or failed persistence stops the session and joins the verifier;
the controller never redispatches verification or leaves its reader running after
return. The byte receipt does not
release ownership or mark the deployment protected. The production admission
factory and complete base/PITR/DR/restore acceptance are still required before
CLI deployment can be enabled.

Host-report freshness is checked when byte verification begins: the window
report must be at most 30 seconds old then, and the bridge report at most 30
seconds old at the later of the two reports. During deployment the bridge is a
separate, earlier frame; the host's interval between the two reports plus
controller delivery delay can exceed 30 seconds (live attempt 142: 32 seconds).
Maintenance and resume read the window first, so there the bridge is the later
report. That exact report binding remains fixed during the bounded read;
provider metadata and
account checks use the current time before and afterward. A slower read cannot
extend its original deadline, and stale input, clock regression, changed metadata
or an exhausted budget still returns no receipt. Ownership refreshes remain a
separate live requirement throughout controller verification.
