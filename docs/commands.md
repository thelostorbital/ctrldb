# CLI reference

Default builds provide local checks and read-only discovery and refuse live
mutations. Explicitly enabled development builds expose the guarded execution
commands documented below; full live acceptance remains pending. Start with the
[development quick start](quick-start.md) for the supported workflow and limits.

## Validate a manifest

```sh
ctrldb validate --manifest environment.yaml --json
```

Validation checks the complete manifest schema and local policy rules. It
rejects
unknown and duplicate fields, multiple documents, embedded credentials, and
files larger than 1 MiB. Success does not establish provider readiness or mean
that every capability described by the manifest is implemented.

### Validate new single-node provisioning inputs

```sh
ctrldb validate --manifest environment.yaml --provisioning --json
```

New deployments require explicit network creation inputs alongside the existing
`spec.gcp.network` and `spec.gcp.subnet` names:

```yaml
# Fragment of spec.gcp, not a complete manifest.
networkProvisioning:
  cidr: 10.20.0.0/24
  router: ctrldb-staging-router
  nat: ctrldb-staging-nat
```

The projection requires one replica-set member, matching region/zone selections,
a zonal XFS data disk, and a same-project host identity. New resource names must
use the appropriate CtrlDB namespace; disposable deployments require
`ctrldb-test-` names. Shared VPC and multi-member provisioning are rejected.

Whenever `networkProvisioning` is present, ordinary manifest validation also
checks its private canonical IPv4 range, a usable host address, and separation
from declared restore and test networks. GCP reserves the first two and final
two addresses of a primary IPv4 range; see [GCP subnet
addressing](https://docs.cloud.google.com/vpc/docs/subnets).
Overlap with existing cloud ranges, resource collisions, permissions, prices,
and available machine/software versions require later provider checks;
planning refuses overlapping ranges.

JSON uses `ProvisioningValidationV1`, includes the complete manifest hash, and
reports `providerVerified: false`. This command does not generate an executable
plan or enable provisioning. The existing manifest validator remains available
without `--provisioning` for discovery and compatibility checks.

## Inspect an operation's local evidence

```sh
ctrldb operation inspect --state-dir /abs/state --operation op-<id> --json
```

This command works offline, including after approval expires. It reads the
existing private directory, attributes deployment/restore records by exact
operation ID, and associates hash-named lock/policy journals through their
original parsed intent. It prints filenames, byte counts and SHA-256 digests,
never record bodies. It does not contact GCP or acquire ownership.

`OperationInspectionV1` distinguishes `incomplete`, `release-uncertain`,
`invalid-evidence` and `historical-terminal-recorded`. The last state means that
the supported local terminal record matches its local intent and historical
approval checks. It does not prove the current remote lock, provider quiescence,
database health or recoverability. Restore outcome `failed-cleaned` remains
visible. Generic records marked `syntax-valid-unverified` have only passed JSON
syntax/duplicate-field checks; their provider semantics are not verified.

Exit 0 means a historical terminal record was found and checked; exit 7 means
that record reports a failed-but-cleaned restore; exit 8 means incomplete or
uncertain local evidence. Exit 3 means invalid evidence or an unsafe, changing
or unreadable directory; exit 2 means invalid command arguments. Missing local
records never establish that no provider mutation occurred. No exit code grants
permission to resume, release ownership or delete a resource.

All matching records must be regular mode-0600 files in a private directory.
Symlinks, replacement during inspection and listing/content changes refuse the
report. Limits are 4,096 directory entries, 16 MiB per matching record and 256 MiB
total. Temporary files, subdirectories and other names are counted as ignored;
records not attributed to the selected operation are counted separately. Inspect
those entries privately before drawing a closure conclusion. A live operation
can change its records and cause refusal; do not stop it merely to obtain this
report. See [incident recovery](incident-recovery.md) for the next investigation
steps. The command provides diagnostics, not manual lock closure.

## Preview backup retention and storage capacity cost

```sh
ctrldb retention preview --state-dir /abs/state --apply-operation op-<id> \
  --gcloud /abs/google-cloud-sdk/bin/gcloud --forecast-seconds 2592000 \
  --new-bytes-per-bucket 1073741824 --json
```

This read-only command requires a completed apply, the original home and DR bucket
creation records, and the enrolled guest identity. It derives the account and
project from those records, verifies original bucket generations and creation
timestamps, and refuses identity drift or local record changes. Both buckets are
listed twice; concurrent changes require a fresh invocation. No PBM command,
lock acquisition, cloud write, or deletion occurs.

`DeploymentRetentionV1` reports the manifest policy, recognized home-bucket
backups and PITR dependencies, active/expired holds, overdue candidates, and
storage totals for both buckets. The daily tier uses a rolling UTC cutoff; weekly
and monthly tiers retain the newest full backup in each included ISO week or
calendar month, including the current period. The newest backup is always kept.
The daily cutoff and held ranges also retain their preceding PITR base and all
observed chunks after the oldest required base. Named, prefix, time-range,
historical-prefix and provider object holds preserve matching candidates.

Only completed, full, single-member logical backups written by the supported
PBM 2.15.0/MongoDB 8.0.32 shape with s2 compression are classified. Unsupported,
failed or malformed recognized metadata refuses the preview; backup metadata is
read at most eight objects at a time, and the first refusal stops further reads.
Unknown live objects,
historical prefixes, noncurrent generations and soft-deleted generations remain
outside overdue candidates. Listing is bounded to 10,000 generations per bucket
and 32 pages per listing; policy classification permits 1,024 backups. Larger
or incomplete inventories refuse the report.

The capacity subtotal uses fresh regional Standard storage prices, current live,
noncurrent and observed soft-deleted bytes, plus the explicit additional bytes
in **each** bucket for the full forecast interval. `--forecast-seconds` must be
1–31,622,400; `--new-bytes-per-bucket` must be explicitly supplied, including zero.
There is no deletion credit. API operations, transfer, discounts and unknown bytes
are excluded. Non-Standard objects make that bucket's subtotal unavailable.
When soft delete is disabled, previously soft-deleted objects cannot be enumerated
by this API and remain explicitly unpriced; see the
[Storage objects.list API](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/list).
Observed bytes created in the last 24 hours are neither net growth nor a complete
write history. The forecast is a capacity scenario, not a spending cap.

Exit 0 means the informational preview completed, even with gaps or unavailable
costs. Exit 3 means required evidence was refused; exit 2 means invalid arguments.
`deletionAuthorized` is always false. A preview expires within ten minutes and
does not establish active PBM operation state, recent restore verification or DR
recoverability. The configured `verificationMaxAgeDays` remains a manual check.
See [manual retention review](retention.md) before maintenance. Current evidence
is from local fixtures and offline SDK HTTP tests; live acceptance is pending.

## Read deployment status

```sh
ctrldb status --state-dir /abs/state --apply-operation op-<id> \
  --gcloud /abs/google-cloud-sdk/bin/gcloud [--json]
```

Status requires the saved approval, completed apply record, DR transfer record,
and monitoring record. It derives the account, project, zone and original numeric
VM identity from those records. Incomplete applies and corrupt records are
refused. Reads check the active account and project number, observe the VM before
and after telemetry collection, and reject local record changes during the run.
No lock, host command, repair, alert send or cloud mutation occurs.

The text report and `DeploymentStatusV1` JSON include VM identity, CPU, memory,
root/data disk usage, MongoDB primary, PBM agent/storage, PITR state/lag, backup
age, scheduled backup age/result, health-probe result and TLS expiry. They also
include the existing DR-copy, heartbeat and alert-policy follow-up checks and
recorded protection gaps. Missing or stale metrics are `unknown`; a missing,
replaced or stopped original VM is `failed`. A report is a bounded observation,
not continuous health monitoring or proof of an application connection.

Health metrics must be at most 15 minutes old. The scheduled backup result may
be up to 30 hours old. CPU above 0.85, memory above 90%, and filesystem usage
above 80% warn. PITR lag above 900 seconds, backup age above 36 hours, and
scheduled backup age above 30 hours fail. Ages include elapsed time since the
sample when classified; displayed values remain the original sample values.
TLS below 60 days warns and below 14 days fails. Failed primary/PBM/PITR checks
and nonzero probe or backup exit codes fail. These point-in-time thresholds do
not reproduce alert-policy evaluation windows. Policy presence does not prove
notification delivery, and backup metrics do not replace a restore rehearsal.

Exit 0 requires every check healthy or verified with no recorded protection gap.
Exit 7 reports an observed failure. Exit 8 reports warnings, unknown telemetry,
pending verification or protection gaps. Exit 3 refuses unusable observations
without emitting a partial report. Keep status output and local records private.

**Verification status:** tested with offline SDK HTTP responses and local
fixtures. A live completed-deployment status check remains pending.

## List project inventory

```sh
ctrldb inventory --manifest ./deployment.yaml \
  --account operator@example.invalid --gcloud /abs/path/to/gcloud
ctrldb inventory --manifest ./deployment.yaml \
  --account operator@example.invalid --gcloud /abs/path/to/gcloud --json
```

`provision inventory` accepts the same flags. The manifest selects the project
and the supported deployment shape. Discovery reads the whole project for the
12 kinds in its closed scope: networks, subnetworks, routers, NATs, firewalls,
instances, disks, addresses, service accounts, custom roles, buckets and secrets.
The result includes resources belonging to other environments and operators.

Text output lists names, locations, provider paths, available immutable IDs,
empty kinds and inventory API states. An immutable ID marked `not observed`
must not be inferred from the name or provider path. JSON uses the existing
`ProvisioningInventoryV2` shape with `scope`, `resources`, `apis`, observation
times, manifest hash and revision, matching `provision preflight --json`.

The command reads provider metadata only. It does not read secret payloads or
acquire a lock. Missing permissions, failed discovery, expired evidence or a
target mismatch return exit 3 without a partial inventory. Exit 0 means the
scoped inventory was read; it does not establish ownership, deletion authority,
database health, or backup protection. Resources outside the listed kinds are
not covered. Use the completed operation's `provision verify` checks for its
DR copy, heartbeat, alert policies, firewall rules and backup tag bindings.

## Inspect notification channels

```sh
ctrldb provision notification-channels --project example-project \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud --json
```

This read-only diagnostic compares two complete Cloud Monitoring channel
inventories under the explicit account and project. It discovers the numeric
project identity and checks it before and after the reads. Partial pagination,
changed inventories, failed permissions, cancellation or expired observations
produce a failure without a successful report.

`NotificationChannelsV1` lists channel names, types, enabled state and provider
verification status. An omitted enabled state remains unknown; omitted
verification status remains unspecified. Destinations, arbitrary channel labels,
descriptions and user metadata are excluded. Without `--json`, the command
prints
a compact channel list.

The result is configuration discovery only. `deliveryVerified` and
`mutationAuthorized` are always false. The command does not create channels,
change subscriptions, send verification messages or test alert delivery. An
empty list is a successful inventory, not evidence that notifications are ready.

## Inspect a deployment before provisioning

```sh
ctrldb provision preflight --manifest environment.yaml \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud --json
```

This read-only command accepts the single-node provisioning configuration above.
It verifies the ADC account and the project,
observes region and zone
availability
and machine types, and inventories networks, subnets, routers/NAT, firewalls,
instances, disks, addresses, service accounts, buckets, and secret metadata.
It does not read secret payloads. Authentication and configuration safeguards
are the same as for harness discovery; global account/project settings are not
changed.

The `ProvisioningInventoryV2` output explicitly lists its resource-kind scope,
and binds its revision to the complete manifest hash. Every required source must
succeed; partial reads, expired observations, and foreign target evidence fail
without a successful inventory. The reader does not query deferred
Run/Scheduler, snapshot or resource-policy inventories. It includes project
custom roles, including soft-deleted roles, to detect escrow-writer name
collisions. API states cover inventory services, not the full deployment API
enablement plan.

This evidence does not establish software compatibility, creation permission,
database health, safe deletion ownership, or global bucket-name availability.
An empty project bucket list cannot prove a bucket name is available. Keep real
inventory output private. Ctrl-C cancels provider reads; live apply remains
disabled.

## Review a deployment plan

```sh
ctrldb provision plan --manifest environment.yaml \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud \
  --plan-out deployment-plan.json
```

This performs fresh scoped discovery and writes a create-only, mode-0600
`ProvisioningPlanV2` review artifact. It binds the complete manifest, inventory
revision, account, expiry, root resource identities and their relationships,
and the ordered deployment sequence. Existing targets require separate adoption;
they are never silently reused or listed for cleanup. An unavailable or
deprecated
machine type, stale evidence, or conflicting resource identity blocks the plan.
So does a planned subnet or restore-subnet range that overlaps any existing
subnet range in the project, in any network or region, primary or secondary;
the refusal names the overlapping subnet. Choose a free range in the manifest.

New plans include the exact control-bucket insertion request: the manifest's
project, name and region, STANDARD storage, uniform access, enforced public
access prevention, versioning, and 30-day soft delete. It includes review
correlation labels and no retention lock or lifecycle rule. These settings are
hashed review inputs; they do not authorize creation or prove cleanup. Older
plans remain inspectable but must be regenerated to include this request.

New plans also record the audit bucket's exact insertion request: its manifest
project, name and region, STANDARD storage, uniform access, enforced public
access prevention, versioning, review labels, and soft delete explicitly
disabled.
The insert has no retention or lifecycle rule. The separate reviewed policy
requires a 365-day retention lock and archive transition after 365 days, with no
delete lifecycle rule, only after continuous environment ownership is
established.
Creation alone does not prove that retention is configured or locked. Older
plans
must be regenerated to include these audit settings.

Planning also resolves the manifest's boot-image family, reads the exact numeric
image ID, and checks that the family still points to that image. The saved image
identity is included in the plan hash. The review and its initial
inventory/image
evidence have separate expiry times; later checks must obtain fresh provider
evidence within the review window. Image changes, deprecation, an unsupported
architecture, or a source image larger than the requested boot disk stop
planning.
Discovery alone does not establish that the image's kernel and runtime have
passed release acceptance. The image's numeric ID is shown during plan
inspection.

Planning also reads both project and zonal inherited metadata twice. Unknown
keys, startup hooks, changed fingerprints, denied reads, or stale observations
stop planning. Only keys disabled or overridden by the explicit instance profile
are accepted. Only key names, counts and fingerprints reach these checks, never
metadata values. These checks must still be fresh when the plan is written.
They are transient planning checks, not a provider fence or execution authority;
execution must repeat them immediately before creating the VM. Saved review
artifacts do not preserve live metadata clearance.

Image-pinned plans include separate boot/data `disks.insert` request bodies,
with explicit project, zone, size, type, and ownership labels. The boot request
also records the expected source-image ID and creation time; the data request
has no source image. Rendering supports zonal `pd-balanced`, `pd-ssd`, and
`pd-standard` disks. Other disk profiles are rejected. These are review inputs,
not evidence that creation or cleanup has been verified. Before execution,
the source image must be rechecked, and the created boot disk must report the
approved `sourceImageId`. VM attachment must keep both disks non-auto-deleting.

The VM review request attaches those two disks explicitly and includes one
private IPv4 interface, OS Login, blocked project SSH keys, disabled serial-port
access, Shielded VM settings, deletion protection, and the selected host service
account. It does not allocate an external address or consume a reservation.
Its dependency list requires original creation receipts and revalidation of
network, disk, address, and service-account identities. Inherited project
startup/shutdown scripts must be checked before execution. These prerequisites
are listed for the pending executor; a rendered request does not prove them.

Inspect the saved artifact without contacting GCP:

```sh
ctrldb provision show --plan deployment-plan.json
ctrldb provision show --plan deployment-plan.json --json
```

Inspection checks the canonical document hash and reconstructs the resource
list, steps, blockers, and PBM settings from the manifest. Inconsistent or
unsupported
artifacts are rejected, including rehashed edits to derived fields. The output
reports whether the saved review and initial evidence windows are current,
expired,
or not yet valid.
Expired artifacts remain inspectable. Inspection does not refresh inventory,
verify live permissions, or record operator approval; `approvalReady` remains
false while deployment execution is unavailable. JSON output is a sanitized
inspection view; retain the original plan file for its exact hashed bytes.

For the supported pinned host profile, the review includes the exact keyless
PBM storage document and its SHA-256 hash. The initial storage profile uses `s2`
compression and one parallel collection worker. Bucket and prefix come from the
manifest, as do PITR enablement and its interval. Prefixes must be canonical
relative paths of at most 512 ASCII bytes, using letters, digits, `/`, `_`, `-`,
and `.`; empty, `.` and `..` path segments are rejected. Unsupported host or
storage settings appear as an explicit blocker. Rendering this document does
not configure PBM or establish backup protection.

The current host candidate requires an `ubuntu-os-cloud` image from the
`ubuntu-2204-lts` family on `amd64`, MongoDB major line `8.0`, and PBM
`2.15.0`. The manifest's MongoDB and PBM image digests must match the binary's
compiled pins. MongoDB must require TLS with a private CA; client certificates
may be optional or disabled, server certificates may last at most 90 days, and
ACME renewal is outside this profile. A plan containing these settings is a
review of candidate inputs, not a tested host installation or a supported
running deployment.

The current artifact is **not executable**. Its hash includes `mutationReady:
false` and explicit blockers for permission proof, software pins, cost, indirect
resources, cleanup custody, and execution acceptance. Temporary restore
resources
and other indirect objects still need exact identities before execution can be
enabled. The artifact's longer review window does not renew its initial
inventory
evidence or authorize apply. `--json` also prints the saved review. Keep files
containing real infrastructure identifiers private.

Read-only `provision check-network` and `provision check-disks` refresh the
planned network and disk prerequisites for the explicit account. They verify
effective creation permissions, target absence, numeric project identity, and
the boot image where applicable. Their short-lived receipts set
`mutationAuthorized: false`; neither command reserves names or enables apply.
See [provisioning review](provisioning-review.md) for their flags and limits.

## Apply an approved deployment

```sh
ctrldb provision apply \
  --state-dir /absolute/private/operation-records \
  --host-runtime /absolute/path/to/reviewed-runtime-tree \
  --controller-public-key /absolute/path/to/controller.pub \
  --controller-agent-socket /absolute/path/to/agent.sock \
  --confirm-operation <operation ID from the approval> \
  --host-bootstrap <installer> --host-bootstrap-sha256 <sha256> \
  --host-release <release.tar> --host-release-key <key> \
  --host-release-key-sha256 <sha256> \
  --plan deployment-plan.json --approval approval.json \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud \
  --seconds <approved duration> --cost-month <YYYY-MM> \
  <every other forecast flag given to provision cost>
```

The controller public-key file must contain one Ed25519 OpenSSH public key,
already loaded into the explicitly selected SSH agent. CtrlDB checks signing
before cloud mutation and enrolls that exact key. It does not create, import,
export, remove, or automatically substitute agent keys. Closing the CLI's agent
connection leaves the key loaded, so another process can use the same enrolled
identity. Retain the original key and a way to reload it: an agent restart or
key removal can make it unavailable, and CtrlDB will refuse operations requiring
that enrollment. The public-key file alone cannot recover signing access.

Apply is refused unless the binary was built with live apply authorized
(`ctrldb version` reports it). It re-runs the complete `provision cost`
observation with the same forecast inputs and continues only if fresh prices
match the approved quantities and do not exceed the approved subtotal. The
typed operation ID must equal the approval's. Price quotes, and the inventory
quantities they were computed from, stay valid for 60 minutes, never past the
approval or plan expiry; a stage re-prices only when its quote is about to
expire. Resource and permission evidence keeps the ten-minute bound below.
Within one operation, a verified identity (account, configuration and project
number) serves later reads for up to 30 seconds; an identity, IAM or transfer
change made by the operation invalidates it at once. Each resource stage
records the policy seeds this operation created and verified instead of
reading them again, and its evidence window starts after its cost check.

One continuous environment lock covers every stage, in this order: control
storage and ownership; enabling any missing reviewed Google APIs (Resource
Manager, Compute, IAM, IAP, Monitoring, OS Login, Secret Manager, Storage and
Storage Transfer; never disabled by CtrlDB); network, router, address and
identities; administrative
firewall; boot and data disks; private VM; host resource access (upload of the
reviewed `ctrldb-bootstrap` to the control bucket object `bootstrap/<sha256>`,
or adoption of an identical existing object, then the host read role and its
binding, which lets the VM fetch that object at first boot); signed host
installation; data volume; host runtime; credential escrow; protected home and
DR backup storage with deny policies; the host metric-writer grant; controller
enrollment; initialization with escrow, storage, application access and backup
protection and the
independent PITR byte check; activation; host metric descriptors and the
reviewed alert policies; the
hourly DR copy job
([details](backup-protection-evidence.md#independent-dr-copy)); the logged
application firewall ([details](application-access.md)); and closure. Each
stage revalidates
approval, ownership, permissions and cost, records intent before dispatch, and
verifies the result. Resources this apply already created and read back
are trusted by later stages instead of being re-read, until closure's final
inventory observes them all again. Progress
prints each stage name; a stopped apply prints the completed stages.

Project IAM binding writes preserve the original full provider response. Their
verification validates any returned audit-log configuration separately from
the bindings, etag and version compared with policy readback. The write mask
changes only those three fields; it does not change audit-log configuration.

The escrow phase uses separate signed permits for the root password, PBM
password, replica-set keyfile and CA key, followed by a verification-only seal.
Each permit binds the same host claim and configuration, its exact destination,
and the preceding successful receipt. Apply independently reads back each
reported version before collecting fresh readiness evidence and issuing the
next permit. A new permit cannot retry a consumed write or resume a lost claim.
The escrow phase counts as complete only after the seal succeeds.

Before PBM configuration, apply reads all four version histories again. Each
reported version must still be enabled, have the expected replication regions
and payload-checksum marker, and match the host's provider creation time and
etag. Missing, changed or ambiguous metadata blocks advancement. The controller
retains the individual permits, receipts and readbacks in distinct local records
and refuses later ownership checks if a retained readback changes. These reads
do not download secret values; their SHA-256 hashes remain host-reported claims,
not independent proof of recoverability.

The lock has a five-minute lease. CtrlDB renews it every 30 seconds, or sooner
when a stage needs fresh ownership. Each renewal writes the record under a
generation precondition and reads it back exactly. Control storage access is
revalidated in the background when less than 60% of the newest revalidation's
ten-minute evidence remains. The refreshed evidence is installed only after
the current lock generation and bytes match exactly. If fewer than 150 seconds
remain, an observation requires full revalidation itself; in between, renewals
read only the lock object inside that evidence. An observer within five seconds
of an exact write or custody-refresh readback can reuse that readback within
the existing ownership deadline. This does not extend the lease, approval or
ownership proof.
One verified renewal proves ownership for two minutes from the heartbeat it
wrote, and the host accepts controller ownership proofs for at most the same two
minutes. Stages within 30 seconds of the newest verified renewal reuse it. A
lost lock or revoked permission therefore stops the operation within about two
minutes. The bound reflects measured live latency: one renewal with its
revalidation and readback takes about 25–40 seconds against Google Cloud.

Activation installs a controller-signed normal-operation grant and the host
automation described in [host automation](host-automation.md). Closure then
re-reads the original VM and its dependencies once more, reusing nothing,
records intent, releases
the environment lock exactly once and records the released lock. A stopped,
failed or ambiguous apply is never retried or resumed: the lock stays held and
every record under `--state-dir` is preserved. Follow the
[incident procedure](incident-recovery.md) before any new operation.

**Verification status:** the full apply has been exercised only against the
fixture provider and loopback host transports. Live acceptance in a disposable
project, including reboot, delivered-alert proof and a connection from a real
application VM, is still required.

## Verify a completed deployment

Apply ends once MongoDB runs, is protected and has one verified backup. It does
not wait for the first DR copy run or the host's first heartbeat. Check them
afterwards, reading only:

```sh
ctrldb provision verify --state-dir /abs/state --apply-operation op-<id> \
  --gcloud /abs/path/to/gcloud
```

`--state-dir` and `--gcloud` must be absolute paths. Verify reads the completed
apply's own records and reports five checks:

- **DR copy:** the recorded job's first run copied every home backup object
  from before it started
([details](backup-protection-evidence.md#independent-dr-copy)).
- **Heartbeat:** the original VM's own `heartbeat{vm=<name>:<id>}` is at most 15
  minutes old.
- **Alerts:** exactly the alert policies apply installed are present and
  enabled. No notification is sent.
- **Firewalls:** both rules apply created (the application rule and the
  administrator access rule) still exist under their recorded IDs and admit
  exactly what they admitted when apply read them back: network, direction,
  priority, sources, targets, protocols and ports, enabled, with logging.
  For example, a source range `0.0.0.0/0` added later is reported failed.
- **Backup tags:** the home and DR backup buckets still carry the tag
  bindings apply recorded; their deny policies protect a bucket only through
  that binding.

Each check is `verified`, `pending` or `failed`. It exits 0 when all are
verified, 8 while any is still pending (run it again later; the first DR run
is scheduled about seven minutes after apply creates the job), and 7 when any
failed. A failed check leaves the deployment in place; nothing is torn down,
retried or replaced. Follow the [incident procedure](incident-recovery.md).

**Verification status:** exercised against the fixture provider only.

## Delete a disposable deployment

Teardown removes one completed deployment whose manifest class is
`disposable`. It never selects anything by name alone: every resource comes
from the original apply's own verified records in its `--state-dir`.

```sh
ctrldb provision teardown-review --state-dir /abs/state \
  --apply-operation op-<id> \
  --gcloud /abs/path/to/gcloud --output /abs/teardown-review.json
```

Every path given to `teardown-review` and `teardown` must be absolute.

The review lists each recorded resource with its original identity (numeric
ID, unique ID, generation, UID or creation time) and its current state. A
resource whose current identity differs from the record stops the review. The
review is valid for two hours and states what is retained: the permanent
control and audit buckets, enabled APIs, and the protected backup storage.

The review includes a separate `compute-instance-protection` step for an originally
protected VM. Confirming the review authorizes disabling deletion protection
before deleting that exact VM. Teardown verifies the change before deletion and
refuses missing protection state, a changed VM identity, or attached disks with
automatic deletion enabled. Attached disks must match the original reviewed
identities and belong only to that VM. An uncertain protection change stops
without retry.

```sh
ctrldb provision teardown --review /abs/teardown-review.json \
  --state-dir /abs/state \
  --gcloud /abs/path/to/gcloud --confirm-review <sha256> \
  --confirm-environment <environment> --confirm-operation op-<id>
```

Deletion is a live mutation and is refused unless live apply is enabled for the
build. It reopens the original control storage from the apply's records and
takes the environment lock as a new operation. It then deletes in dependency
order: application firewall, DR transfer job, alert policies, channel and
metric descriptors, VM, disks, project bindings, custom roles, secrets, service
accounts, administrative firewall, address, router, subnets and network.

The protected home and DR backup buckets are retained with their deny policies,
tag bindings and tags. Apply requires a project deletion guard that denies
bucket deletion to every principal, and CtrlDB never removes it. The review
lists these as retained. Their backups stay protected and cost little at test
size; the DR copy job is deleted, so copying stops. Each resource is re-read
immediately before its single deletion
and must still be the recorded incarnation. Afterwards it must be observed
absent twice. An already-absent resource is recorded as absent. Any mismatch,
failed dispatch or unconfirmed absence stops with the lock held and every
record kept. The lock is released only after the teardown's terminal intent
is recorded.

**Verification status:** exercised against the fixture provider only. The
complete deletion run (control storage, lock, every reviewed deletion through
the official Google Cloud clients, release) passes on that provider both at
full speed and at emulated live latency (about 1.5 seconds per call; it took
about 11 minutes). `teardown-review` has no such end-to-end test yet, and
neither has run against Google Cloud.

## Close a failed disposable apply

A failed, stopped or interrupted apply is never resumed, and it leaves the
environment lock held. For a `disposable` deployment, a reviewed close
releases that lock so that teardown can then delete what the apply created.
The close itself deletes nothing.

```sh
ctrldb provision close-failed-review --state-dir /abs/state \
  --apply-operation op-<id> \
  --gcloud /abs/path/to/gcloud --output /abs/close-review.json
```

The review reads only the failed apply's own records. It refuses when the
manifest class is not `disposable`, when the apply completed, recorded a
terminal intent (release pending) or was already closed, when it never
created control storage, or when no verified lock write is recorded. It
shows:

- the held lock as the apply last verified writing it: generation, record
  hash and when its lease ended. The close is possible only from five
  minutes after the lease ended. A lease cannot be renewed once it has
  passed, so the apply cannot still be running; the margin covers clock
  difference between workstations;
- every resource whose creation the apply verified, with its recorded
  identity;
- every **uncertain** step: one whose creation was attempted (an intent or an
  unsuccessful result is recorded) but never verified. Such a resource may
  exist without a proven identity. Teardown never deletes it; it is listed
  as retained, to be investigated by its original request.

The review is valid for two hours.

```sh
ctrldb provision close-failed --review /abs/close-review.json \
  --state-dir /abs/state \
  --gcloud /abs/path/to/gcloud --confirm-review <sha256> \
  --confirm-environment <environment> --confirm-operation op-<id>
```

The close is a live mutation and is refused unless live apply is enabled for
the build. It re-reads the apply's records and refuses any difference from
the review, reopens the original control storage from the apply's own
records, and reads the lock again. It refuses unless the lock is the exact
reviewed generation and bytes, still held by the failed apply, with its
lease ended plus the margin. It records its intent, then replaces exactly
that generation with the released record through the same verified lock
write as every other operation (fresh control-storage checks, conditional
write, exact readback). It then records
`deployment-storage-admission-<apply>.deployment-terminal-closed.json`
(state "closed after failure", distinct from a completed apply). Teardown
accepts that record: `teardown-review` lists only the verified resources and
shows each uncertain step as retained. A second close of the same apply is
refused. Every refusal names its step.

**Verification status:** on 1 January 2027 the review and the close ran against
Google Cloud for an apply that had failed while it installed the host. The
teardown that followed deleted the VM, its disks and the host's project binding,
then stopped because it did not accept the project policy left without any
conditional binding. That is fixed and tested against the fixture provider, but
a complete teardown after a close has not yet run against Google Cloud.

## Recover a lost environment

Use this when a deployment's server and disk are gone and its second-region
backup bucket is not. It deploys a new environment that starts with the
restored data. The lost environment is only read, and none of its local
records are needed.

1. Review what can be recovered. This reads the bucket and changes nothing:

    ```sh
    ctrldb provision recovery-review --account EMAIL --project PROJECT_ID \
      --dr-bucket LOST_DR_BUCKET --prefix LOST_PREFIX --replica-set rs0 \
      --gcloud /abs/path/to/gcloud --output /abs/recovery-source.json
    ```

    It chooses the newest completed CtrlDB backup whose files have all reached
    the second region, and follows the copied oplog for as long as it has no
    gap. The recovery point it prints is the newest second the new database can
    hold; later writes are not in that storage.
2. Write the manifest of the new environment. It needs new names for the
    environment, network, VM, buckets and identities, and new address ranges
    for both its deployment and its restore subnet: the lost environment's
    network usually still exists. The replica set, backup
    prefix, MongoDB line and PBM version must be the lost environment's, and
    point-in-time recovery must be enabled.
3. Give the account the Storage Object Creator role
    (`roles/storage.objectCreator`) on the project for the time of the recovery.
    It copies the backup into the new home bucket with this account, and the
    project owner role does not include creating objects. `provision plan` and
    `provision apply` check this before anything is created. A grant with an
    expiry date works. Remove the role when the recovery has finished.
4. Add `--recovery-source /abs/recovery-source.json` to `provision plan`, then
    follow [the deployment workflow](#review-a-deployment-plan) unchanged. The
    plan carries the reviewed source, so approving the plan approves it. A
    source is valid for two hours; review it again after that.

Apply then does two more things than usual. After the backup storage exists it
copies exactly the reviewed objects into the new home bucket. It stops if the
second-region storage no longer matches the review. After the new database has
started, and before any application user exists, the host:

- holds point-in-time recovery off and catalogues the copied backup;
- restores it once, replaying the copied oplog up to the recovery point;
- gives the administrator this deployment's password and removes every other
  restored user and role;
- turns point-in-time recovery on again.

The normal steps follow: new application users, a first backup of the new
environment, activation, monitoring and a new second-region copy.

Before you switch the application over:

- Point it at the new private address, CA certificate and secret. The lost
  environment's database passwords do not work on the new server.
- Create again any database user or role that CtrlDB did not create. The
  recovery removes them and records only how many there were.
- Keep the lost environment's buckets until the new one has its own verified
  backup and second-region copy.

A recovery copies at most 200 GiB, and its restore has to finish inside the
90-minute host session of a deployment. The copy's storage operations and
network transfer between regions are not part of the cost review.

## Rehearse a restore

A restore rehearsal proves that a completed deployment's backups restore. It
restores the newest CtrlDB backup, and then a later point in time, onto a
temporary isolated VM. It checks the synthetic canary documents the health
timer writes every five minutes, then deletes everything it created. The
source deployment, its home and DR buckets and its data are only read.

```sh
ctrldb provision restore-review --state-dir /abs/state \
  --apply-operation op-<id> \
  --gcloud /abs/path/to/gcloud --output /abs/restore-review.json
```

The `--state-dir`, `--gcloud`, `--output`, `--review` and `--host-runtime`
paths of `restore-review` and `restore` must be absolute.

The review comes from the apply's own records plus read-only provider calls.
It contains:

- the base backup: the newest completed `ctrldb-<id>` backup in the
  reviewed prefix;
- the number and size of the objects to copy;
- the derived target: a VM, disks, an address and an IAP firewall rule in the
  deployment's restore subnet, run by its own service account, with an
  operation-scoped copy bucket;
- the priced cost of the target for the review's two-hour validity;
- explicit consent to disable deletion protection on the temporary target VM
    during cleanup. Reviews without this consent are refused.

```sh
ctrldb provision restore --review /abs/restore-review.json \
  --state-dir /abs/state \
  --gcloud /abs/path/to/gcloud \
  --host-runtime /abs/runtime <host release flags> \
  --confirm-review <sha256> --confirm-environment <environment> \
  --confirm-operation op-<id>
```

The rehearsal is a live mutation. It is refused unless live apply is enabled
for the build, and it uses the source deployment's reviewed host release. It
takes the environment lock as a new operation, then:

1. Creates the restore service account and a plain copy bucket, with uniform
    access, public access prevention and no soft delete.
2. Copies the backup prefix into the copy bucket. The fresh listing must still
    hold the reviewed backup metadata generation, and every object must arrive
    with the same size and CRC32C.
3. Creates the IAP firewall rule, the address, both disks and the VM. The VM
    must be in the restore subnet, have no external address and run only as
    the restore service account.
4. Uploads (or adopts the identical existing) reviewed `ctrldb-bootstrap` object
    in the control bucket for the target VM's first boot, adds the target's
    conditional host-read binding, and grants the restore account object
    administration on the copy bucket only. The bootstrap object stays with the
    retained control bucket and is not part of the target's cleanup.
5. Installs, formats, stages and enrolls the target host in
    `restore-rehearsal` mode, with point-in-time slicing disabled.
6. Configures PBM on the copy bucket, resynchronizes and restores the base
    backup. It verifies the newest canary at most ten minutes before the
    backup's last write. PBM advances its configuration epoch after the
    resync and after a logical restore, so from the resync onward the target's
    checks accept a later epoch (and the document hash that changes with it).
    The configuration document, its approved storage, point-in-time and backup
    settings, and the manifest must still match exactly. Live attempt 144
    stopped here before this rule. After the resync the host waits until the
    copied backup is in the catalogue and two reads of the copied oplog window,
    one poll apart, agree (PBM adds the copied chunks while it resyncs). The
    signed base-restore permit lasts up to five minutes, like a storage step,
    and the wait ends 20 seconds before it so the restore can still be
    dispatched under it; the point-in-time permit stays at 30 seconds. Live
    attempt 147 stopped here when the window was read once, 15 seconds after
    the resync, under a 30-second permit. If PBM marks the restore failed, the
    receipt keeps
    PBM's error reduced to plain words (anything with digits, dots, slashes,
    quotes or "@" is dropped); live attempt 148's base restore failed five
    seconds after it started and the receipt could not say why. Live
    attempt 150 recorded the reason: mongorestore refused PBM's connection
    URI because it set a connect timeout that differed from mongorestore's
    own dial-timeout option. The PBM agent URI therefore sets only the
    server-selection timeout, not a connect timeout. Live attempt 151's
    target ended its session during the base restore while a refresh was
    reading ownership; that cancelled read marked ownership lost, so the
    target's failure report was dropped and its cleanup could delete
    nothing. A cancelled read now ends only that call, a failed report is
    recorded even after the session is lost, and the target's log names
    the fixed reason its session ended. Live attempt 153 completed the PBM
    base restore (status done in 11 seconds), but the newest backup was the
    one apply takes before activation starts the health timer, so it held
    no canary and the check failed. On a newly applied deployment, wait for
    the first scheduled backup after activation before rehearsing. Live
    attempt 155 showed that was not the whole cause: its restore used the
    02:30 scheduled backup, which held five canaries, and still found none.
    PBM's logical restore restores only the database named in the agent's
    connection URI (Percona PBM-1254); the URI named `admin`, so every other
    database, application data included, was silently skipped while PBM
    reported success. The URI now names no database (`authSource=admin`
    still selects the user's database). The
    host then ended its session while a controller ownership refresh was
    reading the lock; the cancelled read made the lock manager treat
    ownership as lost, and cleanup again deleted nothing. That refresh's
    provider reads now ignore the session's end and stop only at the
    previous proof's expiry.
7. Restores to one minute before the end of the copied oplog. It verifies
    that no canary is newer than that point and that the newest is at most ten
    minutes older.
8. Verifies the original target VM and attached disk identities, disables the
    target VM's deletion protection once, and verifies that change. It then
    deletes every created resource by its recorded identity, in dependency
    order, and observes each one absent twice. The copy bucket is the
    exception: apply requires a project guard that denies bucket deletion to
    every principal, so its objects are deleted and the empty bucket is kept
    and recorded as emptied and retained.

Each creation is recorded before its single dispatch and is never retried.
Each created resource must then be observed twice under its recorded numeric
or unique ID. If a later step fails, the target is still deleted from the
records. The lock is released only when no dispatch was ambiguous and every
created resource is verified absent (the copy bucket: verified empty and kept).
Otherwise it stays held with every
record for the incident procedure.

A verified rehearsal is the recovery evidence that VM maintenance and data-disk
growth require. It stays usable for the number of days in the applied manifest's
`verificationMaxAgeDays`, counted from the end of its point-in-time restore. One
rehearsal can serve both.

**Verification status:** creation ordering and refusals are exercised against
a synthetic provider; the host restore exchange against loopback fixtures.
Live acceptance is still required.

## Inspect a disposable harness

```sh
ctrldb test-harness preflight --manifest environment.yaml \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud --json
```

This command requires a disposable harness manifest. It uses the same sealed
read-only provider client as planning, independently of pricing evidence. Its
API reads use the Application Default Credentials file and official Go clients
and do not run `--gcloud`; only commands that open an IAP tunnel run it, and
those require version 560.0.0, 565.0.0 or 586.0.0. See
[Google Cloud access](distribution.md#google-cloud-access).
It does not select or change the global account or project. The project, region,
and zone come from the manifest; the account is explicit.

JSON output identifies its schema as `HarnessPreflightV1` and includes the
resource inventory, required API states, evidence revision, and expiry. A
successful read is an inventory observation, not permission to mutate or proof
of database health. Disabled APIs remain visible in the inventory. Failed,
stale, or mismatched evidence returns exit code 3 without a success document.
Keep real inventory output private. Ctrl-C cancels active provider reads and
stops any local `gcloud` process it started.

With `CTRLDB_PROVIDER_TRACE=<new file>` set, each traced call (listed below)
appends one JSON line to that file (created with mode 0600 when absent; an
existing file must be a private regular file, not a symlink, and is appended to
so plan, cost, approval and apply share it): command, path, start time,
duration, exit status, failure kind, redacted stderr and the output digest and
length. Every HTTP request an official Google client sends writes one
`google-http` line: method, host and path (a path segment naming a person or
service account becomes `<principal>`), query parameter names without their
values, the HTTP status as the exit status (`-1` when no response arrived) and
the failure kind (`http-<status>`, `canceled`, `timeout` or `other`); request
and response bodies are never recorded. The region, zone, machine-type and
enabled-service reads also write one logical `google-client` line per read,
keeping the output bytes of the first three, and the local `gcloud info` pin
checks write `process` lines. The IAP tunnel writes no trace line. The account
is replaced with `<account>`. The trace is forensic only and never changes a
call's outcome.

Bucket inventory includes the provider generation as an exact decimal
`immutableId`. A same-name bucket with a different generation changes the
observation revision and requires a new plan. Missing or malformed generations
fail discovery. This identity evidence does not authorize bucket deletion;
bucket cleanup remains blocked.

## Inspect provider activity

```sh
ctrldb test-harness activity --manifest environment.yaml \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud --json
```

This read-only command performs fresh harness discovery, then checks pending
Compute operations in the global, manifest-region, and manifest-zone scopes,
and executions of the configured wipe job. It emits
`BootstrapProviderActivityV1`
with an expiring `quiescent` observation. Exit code 0 means the observation
succeeded; inspect `quiescent` to distinguish idle from active or uncertain
execution states. A failed, malformed, or expired read returns exit code 3
without a success document. This observation does not establish ownership,
authorize lock release, or prove that a database deployment is healthy.

## Cleanup and interrupted operations

Live apply and automatic wipe remain blocked. The internal network cleanup
adapter requires a durable claim tied to this operation’s original creation
evidence, rechecks dependencies, and deletes by numeric provider identity.
Plain resource records and names do not grant deletion authority. This adapter
is not yet exposed as a CLI cleanup command.

Service-account creation evidence preserves the original provider ID. IAM
rollback selects that numeric ID and verifies its absence, so reusing an email
cannot redirect deletion to a replacement account. After a successful delete,
verification polls complete inventory within a bounded timeout to allow for
delayed provider visibility. It never repeats deletion; failed reads,
cancellation, or expiry leave cleanup unverified. This safeguard does not
enable the complete IAM rollback or live apply workflow.

If an operation is interrupted, preserve its approval, operation records,
provider operation IDs, resource incarnation IDs, and lock evidence. Inspect
provider operations and resource dependencies using explicit account/project
selection. Do not delete a lock to force progress, adopt old test resources as
cleanup targets, or issue name-only deletion. An unknown outcome is unresolved
until authoritative provider evidence establishes what occurred. This build
has no automated recovery/closure command; preserve blocked state for manual
investigation.
Use the [incident and recovery procedure](incident-recovery.md) to collect the
exact evidence and rehearse recovery from an isolated protected backup.

IAM role mutation records preserve the original provider revision. A concurrent
revision change stops verification and prevents rollback from claiming that
revision. The internal conditional custom-role deletion path still requires
exact creation custody and does not enable full IAM rollback or live apply.

## Disposable harness namespaces

A harness can use an explicit session prefix, such as `ctrldb-test-abcdef12-`.
The optional suffix contains 8–16 lowercase hexadecimal characters. Set its
network names consistently in the manifest:

```yaml
# Fragment of spec.testIsolation; retain the other required manifest fields.
namePrefix: ctrldb-test-abcdef12-
network:
  vpc: ctrldb-test-abcdef12-vpc
  subnet: ctrldb-test-abcdef12-subnet
  cidr: 10.40.0.0/24
  nat: ctrldb-test-abcdef12-nat
```

Plans derive the router, permanent firewall names, node tag, and custom role IDs
from this prefix. Service-account names, buckets, and job names remain explicit
manifest fields. Changing the namespace requires new permission evidence and a
new plan. The original `ctrldb-test-` prefix remains readable. Names alone do
not establish resource ownership. Live CLI apply remains disabled in this
build.

## Bootstrap evidence files

The internal coordinator writes private inventory and recovery runbook snapshots
for the held and released lock boundaries. Filenames begin with
`bootstrap-<operation-id>-held-` or `bootstrap-<operation-id>-released-` in the
explicit state directory. These immutable snapshots describe historical remote
evidence; neither claims operation completion. A conflicting file blocks
completion and is preserved.

After terminal provider checks, the coordinator creates and reads back the final
`operations/<environment>/<operation-id>.json` audit record. It binds the exact
released lock, release result, step-result hashes, and generated document
hashes.
A failed or ambiguous final write remains release-pending. These safeguards do
not enable live CLI apply in this development build.

### Read-only permission verification

```sh
ctrldb test-harness permissions --manifest <path> --account <account> \
  --gcloud <absolute-path> [--initial-permissions] [--json]
```

Runs fresh provider discovery and the planner's complete Policy Troubleshooter
permission catalogue without requiring a price table. The API must already be
enabled. Failed, denied, unknown, malformed, or expired evidence returns a
precondition failure with no success JSON. Successful JSON is the complete
`PermissionEvidenceV2` record, bound to the explicit account and configuration.
This short-lived proof does not authorize apply or replace dispatch-time checks.

Permission evaluation calls the Policy Troubleshooter v3beta API through the
official Go client and uses its combined allow/deny
result. CtrlDB rejects contradictory or
incomplete responses. With `--initial-permissions`, it verifies only the exact
project-scoped requirements and emits `PermissionEvidenceV3`, which lists all
remaining resource tuples as deferred. The same flag on `test-harness plan`
produces a V7 plan whose deferred permissions are explicitly unverified. Plan
review displays `deferred`; compensation requirements without positive evidence
are displayed as `requires-proof`. V6 plans retain their complete V2 evidence.

Initial planning evidence cannot authorize a step. Before execution, every exact
resource permission must be positively verified and bound into its durable
claim.
For staged plans, confirmation must occur within the initial evidence window.
Once started, the coordinator renews observations and step permission evidence
without extending the reviewed plan expiry or changing approval. Permission
refresh verifies the selected account, ADC, project
and permission API separately from resource inventory. This narrow evidence never
replaces the lifecycle’s resource-state observations. Each observation
and permission window remains bounded to five minutes; the continuous lock's
authorization is capped by approval and plan expiry. Expired or missing evidence
still prevents dispatch. Legacy plans retain their original evidence deadlines.
Staged control-bucket creation has its own project-scoped claim. Configuration
waits for a separate bucket-scoped proof and must match the original insertion's
generation and creation time. A configuration claim cannot recreate a missing
bucket; interrupted or ambiguous creation requires investigation.
Audit-bucket configuration also checks the original creation identity before
configuration and between versioning and lifecycle updates. Retention locking
also refuses a bucket generation that differs from fresh discovery or changes
during retention configuration. Retention configuration requires an empty policy
and an atomic metadata-version precondition; a concurrent change stops the step
without overwriting the policy or proceeding to its irreversible lock. These
conditional retention requests use the Cloud Storage JSON API through the
official Go client with an `ifMetagenerationMatch` precondition.
A parent-project decision never substitutes for that proof. Live apply remains
disabled while staged execution and creation boundaries are being connected.

### Interrupted identity provisioning

Bootstrap phase results preserve the numeric IDs of service accounts whose
creation succeeded, including when a later verification fails or the operation
is interrupted. These IDs remain attached to a recovery-required result; they
do not authorize deletion or turn a failed operation into a successful one.
A same-email replacement is a different account. Investigation must use the
recorded numeric ID and fresh provider evidence before any cleanup. Older
results without creation evidence cannot establish ownership of an account.

Bucket provisioning sends one Cloud Storage JSON API insert through the
official Go client to capture the original bucket generation and creation
time; insert retries are disabled. A later same-name lookup cannot establish
creation ownership. The adapter writes a private creation intent before dispatch
and an exclusive receipt before any subsequent provider action. Preserve these
files in the configured work directory during interruption recovery; they are
durable evidence, not temporary upload files. An existing intent prevents blind
redispatch. The preclaim audit step creates only the bucket; configuration
follows
under its durable claim. Live apply remains disabled pending full acceptance.

Remote record storage retains the original bucket generation and creation time
from the durable insertion receipt for the lifetime of its storage client.
Audit and control object operations check that identity before and after I/O.
Missing creation evidence, disappearance, or replacement stops the operation;
a new client cannot adopt an existing bucket simply by observing its name.
A detected change after dispatch requires investigation because the object
request may already have completed. These checks are separate from object
generation preconditions and do not make bucket checks atomic with object I/O.

The provider audit and control stores renew exact record permission proofs
within the original plan and approval deadlines. Audit writes are append-only
and restricted to the approved plan and operation. Control writes accept only
the approved environment’s record names; replacement requires the current
object generation. A canceled request stops waiting even when another request
is refreshing permissions. Runtime composition and live bootstrap acceptance
are still incomplete.

Record metadata reads use an exact current-object Cloud Storage request; typed audit
listings use a recursive prefix with noncurrent versions excluded. Pagination
continues through empty pages with a continuation token. Repeated tokens or the
bounded page limit fail without claiming complete evidence. This avoids
object-list
CLI behavior that includes older generations or stops at a directory level.

For staged control-object proofs, IAM policy lookup uses the object's exact
bucket while the condition context retains the exact object name, type and
service. A grant for another bucket or a project cannot satisfy that proof.
Lock replacement requires `storage.objects.create` and `storage.objects.delete`,
as required by the [Cloud Storage insertion
API](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/insert).
The adapter still exposes only generation-conditioned replacement; it has no
object deletion command. Metadata-update permission alone cannot renew a lock.

For deployment host preparation, the exact lock-object read is checked directly
on the original VM as its attached service account before each SSH host command.
The check verifies the VM identity and original control bucket, and requires an
unambiguous successful object metadata read. If access is denied or the read
fails, the host command does not start. This preflight does not change IAM,
write the lock, or print credentials; the binding verification record does not
claim that object access was already proven by Policy Troubleshooter.

### Host-secret escrow review

A provisioning review includes the four escrow secret parents and the custom
writer role when `host.secretsEscrow.enabled` is true and `secretPrefix` is
exactly
`ctrldb-<environment>-escrow-`. The configured replication regions are
preserved.
The role contains only `secretmanager.versions.add`, with separate grants on
each
secret and no new reader grants. `trustedProjectReaders` can declare exact,
existing project-level Owner or Secret Accessor role/member pairs that the
operator accepts as payload readers. The review hashes that list; it never
grants those roles. An undeclared reader, an ancestor or conditional reader
grant, or a group cannot satisfy the exception. This manifest declaration does
not replace the later exposure approval. Unsupported settings remain explicit
plan blockers; the planner does not enable escrow or rewrite the prefix.
Disposable harnesses do not support escrow.

The review contains host file paths and destination names, never secret values.
An existing target, including a soft-deleted custom role, requires explicit
remediation or adoption. A saved plan does not prove IAM protection, authorize
escrow writes, or demonstrate recovery after host loss.

Use `ctrldb provision escrow-audit` with the manifest, explicit account and
absolute gcloud path to verify Secret Manager read and write audit configuration
before creating escrow sinks.
It checks the project and ancestor policies twice and fails on incomplete
coverage or drift. The diagnostic does not prove log delivery or retention and
never authorizes a secret write.

### Data-disk growth review, consent and execution

`provision grow-review` reads a completed apply and its recent verified restore
rehearsal, then checks current capacity, backup availability/protection and a
full-month cost forecast. It does not resize a disk or acquire ownership.
The original-volume path currently rejects an already-expanded disk; verified
prior-growth chains remain under development.

If the original VM also needs a restart, run the VM restart described below
first. The VM review and restart accept only the original disk sizes, so after
a growth they are refused. Both workflows can name the same restore rehearsal
in `--recovery-operation` while it is no older than the applied manifest's
`verificationMaxAgeDays`.

Start from [the fictional workload example](examples/disk-growth-workload.json).
Replace its account, project, apply operation, month and every usage assumption
with the reviewed deployment's values. The example describes October 2026
(31 days, 2,678,400 seconds); it is not a recommended budget or measured workload.
Every monthly `seconds`/`Seconds` value must cover the selected complete UTC month.
Keep field names exactly as shown and include explicit zero quantities. Unknown,
aliased, duplicate, missing and null quantity fields are refused.

Storage quantities separate live, noncurrent and soft-deleted Standard bytes
for `control`, `audit`, `backup` and `dr-backup`; audit Archive quantities are
separate. Retained generations across every prefix count toward the starting
home/DR totals. New scheduled backups, PITR and other writes are additional;
copy traffic must cover the new backup bytes. Restore disk lifetimes must include
cleanup delays. Fill in logging, monitoring, secret replicas/operations, NAT,
internet and directed private-transfer assumptions, including work beyond the
initial deployment. The preview rejects forecasts below observed storage floors
or configured minimums; these checks cannot guarantee future usage or the bill.
A required soft-deleted-object listing that the provider refuses blocks review.

Every path given to `grow-review`, `grow-approve` and `grow-execute` must be
absolute. With the explicit account/project:

```sh
ctrldb provision grow-review \
  --state-dir "$STATE" --apply-operation "$APPLY_OPERATION" \
  --recovery-operation "$RESTORE_OPERATION" \
  --account "$ACCOUNT" --project "$PROJECT" \
  --new-size-gib 200 --workload "$WORKLOAD" --gcloud "$GCLOUD" \
  --output "$REVIEW"
```

The command creates four mode-0600 files: `$REVIEW.current.json`,
`$REVIEW.increment.json`, `$REVIEW.evidence.json`, then `$REVIEW` last. None may
already exist. A failed write preserves partial artifacts; inspect them and use
a new output path. The output displays the operation, review hash, expiry,
irreversible capacity change and recurring monthly increment.
A review is valid for at most 30 minutes. The approval expires with it, so
`grow-approve` and `grow-execute` must both run inside that window.
Review consent is bounded by the reviewed cost and recovery limits. Its evidence
file has a separate, shorter freshness window; execution repeats provider checks
and cannot use expired observations to authorize a resize.

Inspect the review and both forecasts before recording local consent:

```sh
ctrldb provision grow-approve \
  --review "$REVIEW" --current-forecast "$REVIEW.current.json" \
  --increment-forecast "$REVIEW.increment.json" \
  --account "$ACCOUNT" --project "$PROJECT" \
  --confirm-review "$REVIEW_SHA256" --confirm-environment "$ENVIRONMENT" \
  --confirm-operation "$GROWTH_OPERATION" \
  --accept-irreversible --accept-recurring-charge \
  --approval-out "$APPROVAL"
```

This command checks the exact forecast hashes and typed confirmations and writes
a create-only local approval. It performs no cloud calls and does not require a
live-enabled build. Expired reviews must be rebuilt from fresh reads; approving
them does not renew evidence. Saved consent does not establish execution
admission. Execute with the exact saved approval and forecasts:

```sh
ctrldb provision grow-execute \
  --approval "$APPROVAL" \
  --current-forecast "$REVIEW.current.json" \
  --increment-forecast "$REVIEW.increment.json" \
  --state-dir "$STATE" --account "$ACCOUNT" --project "$PROJECT" \
  --gcloud "$GCLOUD"
```

Execution requires a live-enabled build. The controller rechecks creation and
recovery records, current costs and permissions, original numeric identities,
cloud capacity and guest geometry under one continuously held environment lock.
Before resize, a fresh native host check must confirm that recorded scheduled
backup dispatches are complete and PBM has no conflicting operation lock. Missing
original enrollment/activation evidence or unresolved backup activity refuses
execution.
It signs one short-lived login credential, submits one cloud resize, confirms
that original provider operation and grows the original XFS filesystem once.
A separate pinned connection verifies the filesystem before closure releases
the lock and records completion. Exit 0 means these checks and the recorded
release succeeded; an execution failure returns exit 8 and retains evidence.

Only the first growth from the original apply is supported. A second growth,
a resumed partial growth, or an expired credential window requires additional
reconciliation support and is refused. Do not rerun growth after a partial or
ambiguous result: preserve the state directory and follow the incident procedure.
The controller and CLI have local verification coverage; live-provider growth
acceptance remains pending. Use `operation inspect --state-dir "$STATE"
--operation "$GROWTH_OPERATION"` to check saved growth completion against its
approval, resize evidence and filesystem receipts. This remains a local report;
it cannot authorize a retry or establish current provider state.

## Original VM inspection and maintenance consent

Run VM maintenance before any data-disk growth. The VM review and restart accept
only the original disk sizes. After a growth, `vm-review-prepare` meets the
larger disk only during its inspection, after it has taken the environment lock
and issued its certificate, and stops with exit 8. The restore rehearsal named
in `--recovery-operation` may be the one used for growth, while it is no older
than the applied manifest's `verificationMaxAgeDays`.

Preparing a VM maintenance review needs authenticated host inspection. The
temporary OS Login administrator certificate is an explicit, separately approved
effect. First build an inspection proposal from the original local apply records:

```sh
ctrldb provision vm-inspection-review \
  --state-dir "$STATE" --apply-operation "$APPLY_OPERATION" \
  --operation "$INSPECTION_OPERATION" --account "$ACCOUNT" --project "$PROJECT" \
  --gcloud "$GCLOUD" --output "$INSPECTION_REVIEW"
```

All paths given to this and the following VM commands must be absolute. This
command reads local history and creates a review; it makes no provider requests,
and `--gcloud` is checked as a path but not run. The review is valid for 30
minutes; the consent below expires with it, and `vm-review-prepare` must run
before then. Inspect the target instance, original apply,
administrator access level, proposed operation and credential window before
recording local consent:

```sh
ctrldb provision vm-inspection-approve \
  --review "$INSPECTION_REVIEW" --account "$ACCOUNT" --project "$PROJECT" \
  --confirm-review "$INSPECTION_REVIEW_SHA256" \
  --confirm-environment "$ENVIRONMENT" \
  --confirm-operation "$INSPECTION_OPERATION" \
  --accept-admin-certificate --approval-out "$INSPECTION_APPROVAL"
```

This consent permits inspection credential issuance only. A live-enabled build
can then acquire the environment lock, revalidate original identity and access,
issue the temporary credential, inspect the host and prepare a stop or restart
review. Controller use of the credential is bounded to five minutes or its
earlier actual expiry. The certificate lifetime returned by the provider is
independently checked; a local controller deadline does not revoke a certificate.

```sh
ctrldb provision vm-review-prepare \
  --inspection-approval "$INSPECTION_APPROVAL" --state-dir "$STATE" \
  --recovery-operation "$RECOVERY_OPERATION" --operation "$VM_OPERATION" \
  --action restart --workload "$WORKLOAD" \
  --account "$ACCOUNT" --project "$PROJECT" --gcloud "$GCLOUD" \
  --output "$VM_REVIEW"
```

`vm-review-prepare` is not a local step. It is refused unless live apply is
enabled for the build. It takes the environment lock as the inspection
operation, issues the temporary administrator certificate, reads the provider,
and reads the host over an IAP tunnel that runs `--gcloud`.

The workload is explicit `OriginalVMMaintenanceWorkloadInputV1` JSON for the original
apply and billing month. Preparation requires a verified recovery rehearsal,
current running and retained-cost forecasts, and fresh provider and authenticated
host observations. It records the actual review durably before verified lock
release. It never stops or restarts the VM.

On success, the command saves create-only `.running.json`, `.retained.json` and
`.evidence.json` sidecars, followed by the review itself. An uncertain preparation
or release returns exit 8, retains the operation records and does not publish a
review bundle. A failed output write also returns exit 8 and preserves partial
files; the message distinguishes a verified release from an uncertain release.
Investigate the saved records before another operation.

The VM review is valid for at most 90 minutes. The approval expires with it, so
`vm-approve` and the whole of `vm-restart` must finish inside that window;
nothing extends it. One restart may take up to 75 minutes. At measured provider
speed it takes about 38 minutes plus one PITR span, because it completes only
after PBM has stored one new chunk and that chunk is copied to the DR bucket;
the database is available again before that wait. A restart review is therefore
refused, before any lock or certificate, when `spec.pbm.pitr.oplogSpanMin` is
above 20. Approve and start promptly, so a full restart fits the time left.
Inspect all four files before approving the VM action:

```sh
ctrldb provision vm-approve \
  --review "$VM_REVIEW" \
  --running-forecast "$VM_REVIEW.running.json" \
  --retained-forecast "$VM_REVIEW.retained.json" \
  --account "$ACCOUNT" --project "$PROJECT" \
  --confirm-review "$VM_REVIEW_SHA256" --confirm-environment "$ENVIRONMENT" \
  --confirm-operation "$VM_OPERATION" --confirm-action restart \
  --accept-admin-certificate --accept-downtime --accept-pitr-gap \
  --accept-recurring-charge \
  --accept-manual-recovery --approval-out "$VM_APPROVAL"
```

`--accept-admin-certificate` explicitly permits temporary OS Login administrator
certificates for the approved action: preparation access for stop/restart and
recovery access after start/restart. Each credential has at most five minutes
of controller use, clipped to its actual certificate expiry. These permissions
are fixed steps covered by the approval hash; earlier approvals with a different
step set must be recreated with explicit consent.

`--accept-pitr-gap` is required when the review has PITR enabled. Consent is local,
binds the exact action, review and forecast bytes, and does not renew expired
evidence or establish execution admission. Stopping a VM retains billable
storage and network resources. Execution must independently revalidate costs,
identity, recovery, permissions and ownership.

A live-enabled build can execute a reviewed restart with PITR enabled:

```sh
ctrldb provision vm-restart \
  --approval "$VM_APPROVAL" \
  --running-forecast "$VM_REVIEW.running.json" \
  --retained-forecast "$VM_REVIEW.retained.json" --state-dir "$STATE" \
  --account "$ACCOUNT" --project "$PROJECT" --gcloud "$GCLOUD" \
  --controller-public-key "$CONTROLLER_PUBLIC_KEY" \
  --controller-agent-socket "$CONTROLLER_AGENT_SOCKET" \
  --max-recovery-bytes "$MAX_RECOVERY_BYTES"
```

The selected SSH-agent key must be the retained controller key from the original
host enrollment. Select it through its public-key file and SSH-agent socket, and
keep the agent available throughout the operation. `--max-recovery-bytes` is an explicit
per-stage recovery-verification download limit from 1 through 1099511627776 bytes;
choose it to cover the reviewed recovery objects and PITR window.

Execution acquires the original environment lock, issues a preparation
administrator certificate, fences host automation, verifies recovery bytes,
stops the services and engine, and verifies provider stop/start by original
instance identity. It then issues a different short-lived certificate and
verifies host, service, PITR and recovery protection before releasing ownership.
Each SSH transport is bounded by its own credential expiry; credential rotation
does not extend the approval or operation deadline. Credential evidence remains
bound to the operation through final release. The fence command must be sent
while the fresh one-minute instance and quiescence admission is current; the
host's answer is bounded by the signed request instead, because the host
re-reads ownership and re-checks quiescence against the reviewed evidence
before it writes the fence.

Local input and approval failures use the normal usage and precondition exits.
A lifecycle error or unverified release returns exit 8 and preserves the journals
and any retained lock. Do not retry an uncertain operation; investigate the records
and follow the incident procedure. Success requires verified recovery and
verified ownership release. Stop-only and start-only execution commands are not
exposed. Only the first maintenance operation on the original deployment is
supported; a second operation is refused because completed-journal rollover is
not implemented. Preserve completed journals. Live-provider restart acceptance
remains pending.

## Local application rotation review and consent

`user rotate show` inspects a saved canonical `ApplicationRotationReviewV2`:

```sh
ctrldb user rotate show --review "$ROTATION_REVIEW" [--json]
```

Use an absolute path. The summary includes the exact review hash, account,
project, environment, application profile, users, secret name, expiry and lifecycle
policy. Expired and future reviews remain inspectable and are labelled accordingly.
The JSON summary uses `ApplicationRotationReviewDisplayV1`; saved observations
never establish current execution admission.

Record local consent for the exact review:

```sh
ctrldb user rotate approve --review "$ROTATION_REVIEW" \
  --logical "$PROFILE" --account "$ACCOUNT" --project "$PROJECT" \
  --confirm-review "$ROTATION_REVIEW_SHA256" \
  --confirm-environment "$ENVIRONMENT" \
  --confirm-operation "$ROTATION_OPERATION" \
  --confirm-retirement after-grace --accept-manual-restart \
  --accept-admin-certificate \
  --approval-out "$ROTATION_APPROVAL"
```

Use `lock-now` only when the review specifies immediate retirement. The
`after-grace` policy specifies 24 hours. Add `--accept-idle` exactly when the review
allows idle consumers. Manual restart acknowledgement also covers a possible
rollback restart. Inspect health targets and the timeout before confirming the
review hash. Consent binds the complete lifecycle, including disabling the old
secret version without destroying it, health/recovery verification and rollback.

`--accept-admin-certificate` explicitly permits temporary OS Login administrator
certificates for the approved rotation. Each credential has at most five minutes
of controller use, bounded by the actual certificate expiry. This local deadline
does not revoke a provider-issued certificate. The display includes this access
level and duration. Earlier saved V2 approvals without the certificate step are
rejected; inspect the review again and create new consent.

Both paths must be absolute. Consent is written create-only with mode `0600`;
existing files and symlinks are refused. An expired review, mismatched scope or
policy, cancellation, or a regressing clock prevents successful consent. If the
clock expires or cancellation occurs after writing, the command returns failure
and preserves the artifact for investigation.

These commands are local and do not issue credentials or call providers. They
accept V2 lifecycle reviews only. The inspection commands below produce reviews.
A live rotation execution command
is not yet exposed; local consent does not establish live admission.

## Preparing an application rotation review

First create the local proposal for temporary inspection access:

```sh
ctrldb user rotate inspection-review --state-dir "$STATE" \
  --apply-operation "$APPLY_OPERATION" --operation "$INSPECTION_OPERATION" \
  --account "$ACCOUNT" --project "$PROJECT" --gcloud "$GCLOUD" \
  --output "$INSPECTION_REVIEW"
```

Inspect that file, then consent to the exact proposal:

```sh
ctrldb user rotate inspection-approve --review "$INSPECTION_REVIEW" \
  --account "$ACCOUNT" --project "$PROJECT" \
  --confirm-review "$INSPECTION_REVIEW_SHA256" \
  --confirm-environment "$ENVIRONMENT" \
  --confirm-operation "$INSPECTION_OPERATION" \
  --accept-admin-certificate --approval-out "$INSPECTION_APPROVAL"
```

This purpose is `application-rotation-preview`. VM maintenance inspection consent
cannot be substituted in either direction. Consent permits one temporary OS Login
administrator certificate for inspection, with controller use limited to five
minutes. It does not approve application credential rotation.

Prepare a policy file with every field in this order. Formatting whitespace is
allowed; unknown, duplicate, omitted or reordered fields are rejected:

```json
{
  "schema": "ApplicationRotationPolicyInputV1",
  "reviewValiditySeconds": 7200,
  "lifecycle": {
    "restartMode": "manual",
    "waitForRestartSeconds": 1800,
    "allowIdle": false,
    "retirementMode": "after-grace",
    "graceHours": 24,
    "healthChecks": [
      {
        "name": "application",
        "url": "https://app.example.invalid/health",
        "expect": 200
      }
    ],
    "healthTimeoutSeconds": 300
  }
}
```

Replace the health URL with the intended application endpoint. Consent lasts at
most four hours and must cover two restart-wait periods, the health timeout and
seven minutes for the remaining stages. Restart wait is 30–3600 seconds and
health timeout is 1–300 seconds. `lock-now` requires `graceHours: 0`; `after-grace`
requires 24. Health checks require unique names and HTTPS URLs without credentials,
query strings or fragments, with expected status 200.

A live-enabled build can then issue the approved inspection credential and create
the actual review under environment ownership:

```sh
ctrldb user rotate review-prepare \
  --inspection-approval "$INSPECTION_APPROVAL" --state-dir "$STATE" \
  --operation "$ROTATION_OPERATION" --logical "$PROFILE" \
  --policy "$ROTATION_POLICY" --account "$ACCOUNT" --project "$PROJECT" \
  --gcloud "$GCLOUD" --output "$ROTATION_REVIEW"
```

All paths must be absolute. The inspection and rotation operation IDs must be
new and distinct from each other and the original apply. The command opens an
IAP tunnel, so it checks the `--gcloud` installation first, before it writes any
record or takes the lock. This path supports the
first rotation of an originally provisioned profile only. It inspects original
users, secret access and backup protection, records a durable completion and
verifies ownership release. Only then does the CLI write the private, create-only
`$ROTATION_REVIEW.evidence.json` sidecar followed by `$ROTATION_REVIEW`.

The review has five minutes from its first read to its last, so the
backup-protection and secret-access facts in it can be up to five minutes old.
The certificate is issued only when the review is ready to read the server, and
its own five minutes also cover the ownership release that follows. The review
changes nothing; executing a rotation repeats these checks with its own
one-minute limit.

An uncertain credential response, incomplete inspection or uncertain release
returns failure and preserves journals for investigation. Do not retry that
inspection operation. A partial output bundle is also preserved; use a new output
path after resolving the failure. Use `user rotate show` to inspect the completed
review and `user rotate approve` for separate lifecycle consent. Short observation
expiry does not extend to the longer consent window: execution must establish
fresh admission. Live rotation execution is not yet exposed, and live-provider
inspection acceptance remains pending.
