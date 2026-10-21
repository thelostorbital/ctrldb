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
A changed scope, failed read, unresolved permission evidence, cancellation, clock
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

For explicit backup denials, the observer requires the exact recorded policy
in the provider's explanation, including its UID, etag and rendered rules.
The provider must positively match the principal and permission and exclude
both principal and permission exceptions. The observer evaluates only that
rendered rule's `resource.matchTagId` condition against the freshly observed
regional tag binding. The complete configuration must still match after the
matrix. A replaced policy, missing tag, unsupported condition, unknown deny-rule
membership, matching exception or contradictory condition result stops the proof.

This separate tag-bound deny proof handles Policy Troubleshooter's documented
limitation fetching tags for regional resources. It preserves any unknown
provider result in the evidence; it does not relabel that result as a provider
denial. An unresolved allow-policy membership or condition cannot cancel this
independently proved deny rule: IAM deny rules override allow grants. The raw
allow decision remains unchanged in the evidence. Principal access boundary
decisions must remain known.
Writer grants and missing-allow checks still require complete provider decisions.
An absent allow grant or boundary restriction never establishes explicit denial.
See [Troubleshooter's tag limitation](https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access)
and [IAM deny-rule evaluation](https://docs.cloud.google.com/iam/docs/deny-overview).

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
    identity, conditioned on the observed etag, and reads the grant back.
3. It creates one job, `transferJobs/ctrldb-<env>-dr-<operation digest>`. The
    job runs as the transfer identity, copies `<prefix>/` from home to DR with
    `overwriteWhen=DIFFERENT`, removes sink-only objects so they become retained
    noncurrent DR versions, and never deletes from home. Storage Transfer keeps a
    deleted job's name reserved for 30 days, so each operation uses a new name.
4. The job's first run is scheduled for the first whole UTC minute at least
    seven minutes (the documented maximum IAM propagation time) after the grant
    was read back, so apply does not wait for propagation. It then repeats every
    `pbm.replication.schedule`, which must be 1 to 24 whole hours (D-126;
    Storage Transfer cannot repeat more often than hourly). Apply reads the
    created job back once and records it.

Each mutation is admitted against current ownership and cost, recorded before
dispatch, and sent once. An ambiguous or failed step stops apply with the lock
held. Closure requires the created and read-back job.

`ctrldb provision verify` later proves the first run, reading only. It requires
the recorded job unchanged and enabled, its first run to have started within 20
minutes of the schedule and finished within 40 minutes with `SUCCESS` and no
failed objects, and every home object created before that run started,
including the activation base backup, to exist in DR with the same size and
CRC32C. Newer home objects belong to the next run. A run that has not started or
finished yet within those bounds is reported pending; anything else is reported
failed. Verify changes nothing.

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
