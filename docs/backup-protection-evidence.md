# Backup protection evidence

`ReadClient.ObservePBMProtection` collects read-only provider evidence for one
exact host request. The caller supplies the reviewed manifest, original bucket
and deny-policy identities, writer identity, and original VM/disk identities.
Matching names alone are not creation or adoption evidence.

The observer checks protected home and DR storage and evaluates the derived
permission matrix between matching configuration reads. It then checks the
original host service account and disk attachments. The combined result binds
the complete host request, manifest and PBM storage configuration. Its validity
ends at the earliest source expiry or the original outer request deadline.
A changed scope, failed read, unknown permission decision, cancellation, clock
regression or expired evidence returns no usable protection observation.

## Deny policies

Each protected bucket has one project-attached deny policy, conditioned on its
protection tag. It denies bucket deletion, update, IAM changes and tag-binding
removal to every principal, with no exceptions. It also denies object deletion
to every principal except that bucket's one keyless writer: the host identity
on home, for PBM, and the transfer identity on DR, for faithful mirroring.
Overwriting an existing object requires `storage.objects.delete`. No
workstation or control identity is excepted (D-095, D-118). The permission
matrix requires exactly that writer to be granted object deletion on its own
bucket, and every other identity, including the other writer, to be denied.

The older observation adapters for a Cloud Scheduler-triggered transfer job,
run role and delegation policy remain read-only. Apply does not create that
design; it uses the native hourly job described below.

## Independent DR copy

After alerts are installed, `provision apply` creates the home-to-DR mirror
under the same environment lock:

1. It reads the project's Storage Transfer agent and requires
   `project-<number>@storage-transfer-service.iam.gserviceaccount.com`. It
   requires the original transfer identity to still have an empty IAM policy,
   and no job with the operation's name to exist.
2. It grants that agent `roles/iam.serviceAccountTokenCreator` on the transfer
   identity, conditioned on the observed etag. It reads the grant back and waits
   seven minutes, the documented maximum IAM propagation time.
3. It creates one job, `transferJobs/ctrldb-<env>-dr-<operation digest>`. The
   job runs as the transfer identity, copies `<prefix>/` from home to DR with
   `overwriteWhen=DIFFERENT`, removes sink-only objects so they become retained
   noncurrent DR versions, and never deletes from home. Storage Transfer keeps a
   deleted job's name reserved for 30 days, so each operation uses a new name.
4. The job has no start time of day. Its first run therefore starts at creation
   and repeats every `pbm.replication.schedule`, which must be 1 to 24 whole
   hours (D-126; Storage Transfer cannot repeat more often than hourly). Apply
   waits for that first run to report `SUCCESS` with no failed objects. It then
   requires every home object under the prefix, including the activation base
   backup, to exist in DR with the same size and CRC32C.

Each mutation is admitted against current ownership and cost, recorded before
dispatch, and sent once. An ambiguous or failed step stops apply with the lock
held. Closure requires the verified copy.

## What these checks do not establish

Policy evaluation is not a live storage-access probe. These observations do not
prove token issuance, log delivery, successful copying, backup continuity,
restorability or recovery time. They do not authorize host commands or provider
mutations. Production dispatch still needs approved operation admission,
current permissions and continuous environment ownership.

The shipped workflow must separately demonstrate base backups, PITR, independent
DR copying, delivered failure alerts and isolated restoration with synthetic
data. Local provider fixtures and these configuration checks cannot satisfy
that live acceptance requirement.
