# Incident and recovery procedure

This procedure is for the supported single-node MongoDB/PBM deployment shape.
Record the source project, environment, operation ID, numeric resource IDs,
original provider operation IDs, bucket generations, and UTC times in a private
incident record. Use an explicit GCP account and project for every provider read.
Keep connection strings, passwords, CA keys, and secret payloads out of tickets,
shell history, and copied command output.

**Release status:** default builds refuse live mutations. Separately approved
development builds include provisioning, isolated restore rehearsals, and
disposable teardown. The restore and teardown commands require a completed
apply's records; they cannot take over an interrupted operation. These paths
still require live acceptance. This guide does not authorize mutations.

## Lost operator workstation or interrupted CtrlDB operation

1. Stop dispatching changes to the affected environment. Preserve any surviving
    local state directory, reviewed plan, envelope, confirmation, intent, result,
    and verification records. Make a private copy before investigation. Do not
    re-run an interrupted create/delete command to find out whether it worked.
    Run `ctrldb operation inspect --state-dir /abs/state --operation op-<id> --json`
    against that private copy to inventory local evidence without printing record
    bodies or contacting GCP. Preserve the report with the incident record.
    Inspect its ignored/unattributed entry counts; its historical terminal state
    is not current ownership or provider-quiescence evidence. If the directory
    is unsafe or changing, preserve it and investigate the refusal rather than
    altering files to make inspection pass.
2. From a trusted workstation, use the original approved account and explicit
    project. Read the current environment lock and its provider object generation;
    compare the project, environment, workflow, operation, plan hash, envelope
    hash, acquisition ID, holder, heartbeat sequence, and lease timestamps with
    the saved evidence. An expired lease is **not** permission to acquire or
    remove a held lock. Local files and a matching resource name do not prove
    current ownership.
3. Read the exact remote audit envelope, approval, owner, claims, results, and
    final operation record. Verify their hashes and provider generations in
    sequence. For a known Compute operation, inspect its **original** operation
    name and numeric ID in the correct global, regional, or zonal scope. Compare
    the returned target ID, operation type, account, and timestamps with the
    durable dispatch intent. For a Storage Transfer run, inspect the original
    transfer operation and errors. Save raw machine-readable responses privately.
4. Inventory each affected resource by project, type, location, name, and
    numeric incarnation. Check attached disks, routes, addresses, IAM grants,
    object generations, schedules, jobs, and other dependencies. If an outcome
    is ambiguous, a response is missing, or an identity has changed, leave the
    operation blocked. A successful API response or one empty listing is not a
    cleanup or completion proof.
5. Treat a held lock as held until exact lineage, provider quiescence, all step
    results, and the recovery decision are independently checked. A released
    lock without a verified final operation record is release-pending. Preserve
    the lock and audit objects in either uncertain state. CtrlDB currently has no
    supported takeover or manual lock-closure command; obtain an exact,
    evidence-reviewed recovery change before touching the lock. Never delete it
    by name or weaken bucket retention to make progress.

CtrlDB's read-only [provider activity command](provider-activity.md) covers a
disposable harness and a bounded set of provider scopes. Its `quiescent` value
does not prove database health, backup health, or authority to release a
production deployment lock. The generated private bootstrap runbook and
inventory are historical snapshots, not a fresh provider read.

## Recover from a protected backup into an isolated target

Use this route when the source host is lost or its operation state cannot be
safely resumed. Never restore over the source node as an incident shortcut.
The recovery target needs a separately reviewed project or resource namespace,
private network, no application route, and the same pinned MongoDB/PBM versions
and feature-compatibility setting as the selected backup. Record its
creation intent and cleanup procedure before creating it.

For a completed CtrlDB deployment with its original private state directory,
start with the read-only `provision restore-review` command described in
[Rehearse a restore](commands.md#rehearse-a-restore). It prepares a bounded
base/PITR rehearsal; execution requires a fresh review and explicit confirmation.
That path does not replace the manual recovery procedure below when the
workstation's records or source host are lost. Preserve the protected copy while
investigating those cases.

1. Confirm a completed base backup and the desired PITR interval in the PBM
    catalogue. Check PBM agent/storage status, the selected backup metadata,
    oplog continuity, and the original Storage Transfer job's latest successful
    operation and error count. A configured schedule or a copied object alone
    does not prove a restorable recovery point. [PBM explains that PITR requires
    a full backup and contiguous oplog slices](https://docs.percona.com/percona-backup-mongodb/features/point-in-time-recovery.html);
    [Google documents transfer operation inspection](https://docs.cloud.google.com/storage-transfer/docs/manage-transfers).
2. Identify an internally consistent backup object set in the independent DR
    bucket. Record exact object names and generations, including PBM metadata
    and every needed oplog slice. Cloud Storage can list live and noncurrent
    generations with `gcloud storage ls --all-versions`; a generation is per
    object, so choosing the newest generation of each object does not establish
    one consistent backup set. Do not modify or delete the protected source or
    DR objects during investigation. [Cloud Storage version listing](https://docs.cloud.google.com/storage/docs/using-versioned-objects).
3. Make a separately approved, private recovery copy containing that complete
    set. Verify the copied object names, sizes, checksums where available, and
    generations against the recorded selection. Give the isolated PBM host only
    the storage access it needs. Keep the recovery copy separate from the live
    source bucket and record the copy and target in the cleanup ledger.
4. On the **isolated target only**, configure PBM 2.15.0 for the recovery
    bucket and original PBM prefix. Use the host's protected PBM connection
    environment; do not place its URI or password on a command line. Do not run
    `pbm backup` or enable PITR while the target still points to source storage.
    If replica-set names differ, explicitly review PBM's target-to-source
    remapping. Run `pbm status`, optionally `pbm config --force-resync`, then
    `pbm list`; stop if the selected base or PITR interval is missing. [Percona's
    new-environment procedure](https://docs.percona.com/percona-backup-mongodb/features/restore-new-env.html)
    and [replica-set remapping rules](https://docs.percona.com/percona-backup-mongodb/features/restore-remapping.html)
    define these preconditions.
5. After reviewing the target identity, backup name, and expected data-loss
    window, run `pbm restore <backup-name>` for a base recovery or
    `pbm restore --time="<UTC time inside listed PITR range>"` for PITR. Let PBM
    prompt for confirmation; do not pass `-y` as a default. Record the restore
    operation name, start/end times, and `pbm describe-restore` status. If status
    is failed, partial, or unknown, keep the target isolated and investigate;
    do not repeat blindly. [Percona's logical restore](https://docs.percona.com/percona-backup-mongodb/latest/usage/restore.html),
    [PITR](https://docs.percona.com/percona-backup-mongodb/2.15.0/usage/pitr-tutorial.html),
    and [restore-progress](https://docs.percona.com/percona-backup-mongodb/2.15.0/usage/restore-progress.html)
    instructions provide the command behavior.
6. Verify the exact synthetic or application canary records, counts, and
    connection/TLS behavior through the private application path. Record the
    measured recovery duration and the gap between the selected recovery point
    and the incident time. Review application cutover separately. Reconfigure
    PBM to a new protected backup home before taking a new backup or enabling
    PITR; preserve the original backup and DR copy until an independently
    verified replacement recovery route exists.

## Close the incident and clean up

Close each ambiguous operation only with its original durable intent/result,
an authoritative provider operation outcome, current exact-incarnation
readback, dependency inventory, and a recorded human decision. For a session
test, reconcile every created resource and indirect object with the private
ledger. Delete only resources proven to belong to that session, with provider
preconditions or established exclusivity; revalidate identity immediately
before deletion and inventory again afterward. If safe deletion cannot be
proved, preserve the resource and report its identity and expected cost.

For a completed disposable apply, use the read-only `provision teardown-review`
command described in [Delete a disposable deployment](commands.md#delete-a-disposable-deployment).
Inspect its exact resources and retained objects before confirming teardown.
It does not close an interrupted apply or authorize deleting its held lock.
Manual lock closure and recovery after workstation loss still require an
evidence-reviewed procedure. This runbook must be rehearsed with synthetic data
and the shipped commands before it can count as live recovery acceptance.
