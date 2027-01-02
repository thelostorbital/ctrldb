# Incident and recovery procedure

This procedure is for the supported single-node MongoDB/PBM deployment shape.
Record the source project, environment, operation ID, numeric resource IDs,
original provider operation IDs, bucket generations, and UTC times in a private
incident record. Use an explicit GCP account and project for every provider read.
Keep connection strings, passwords, CA keys, and secret payloads out of tickets,
shell history, and copied command output.

**Release status:** default builds refuse live mutations. Separately approved
development builds include provisioning, isolated restore rehearsals, original
VM restart/recovery, and disposable teardown. The restore and teardown commands
require a completed apply's records; they cannot take over an interrupted
operation. These paths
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
    the lock and audit objects in either uncertain state. For a failed
    **disposable** apply, close it with the reviewed
    [close command](commands.md#close-a-failed-disposable-apply): it releases
    only the apply's exact held lock, from five minutes after its lease
    ended, and records which resources the apply created or may have
    created; then run teardown. A close never deletes resources, never
    takes over a lock for further work, and refuses a completed,
    release-pending or non-disposable apply. For any other environment class
    CtrlDB has no lock-closure command; obtain an exact, evidence-reviewed
    recovery change before touching the lock. Never delete it by name or
    weaken bucket retention to make progress.

CtrlDB's read-only [provider activity command](provider-activity.md) covers a
disposable harness and a bounded set of provider scopes. Its `quiescent` value
does not prove database health, backup health, or authority to release a
production deployment lock. The generated private bootstrap runbook and
inventory are historical snapshots, not a fresh provider read.

## Data-volume preparation or readback fails

Preserve the original volume intent, dispatch, receipt, outcome and readback
records. A preparation receipt does not establish successful independent
verification. If readback fails, the deployment remains incomplete even when
formatting and mounting may already have occurred; do not repeat preparation.

When available, the preparation's `transport-failure` record or readback's
`Failure` field contains a local stage label and timeout/cancellation flags.
These diagnostics retain no remote output or original error text. A stage such
as `ssh-handshake` identifies where transport failed, not its underlying cause
or the current disk state. Missing diagnostics in older records are not evidence
of success. Follow the original-resource and ownership reconciliation above
before any recovery decision.

## Operator sign-in expires during an operation

A provider credential-refresh failure can stop an ownership read after resources
have already been created. A generic ownership-binding error does not establish
that the lock disappeared or that no mutation occurred. Confirm the original
process's exit and preserve its records before investigating. If it is still
running, continue observing that process; do not launch another apply.

1. Check the retained provider failure without copying tokens or credential
    material. CtrlDB uses two separate sign-ins, and either can expire (see
    [Google Cloud access](distribution.md#google-cloud-access)). Restore the one
    that failed using the same gcloud installation and configuration (including
    `CLOUDSDK_CONFIG`, if set) used by the interrupted command, and the original
    approved account. Replace the fictional account and project below.

    API calls use the Application Default Credentials (ADC) file. Choose the
    original account in the browser sign-in, then set the quota project again;
    CtrlDB refuses the file if either differs:

    ```sh
    gcloud auth application-default login
    gcloud auth application-default set-quota-project example-project
    ```

    The IAP tunnel to the VM uses gcloud's own sign-in:

    ```sh
    gcloud auth login operator@example.com --no-activate
    ```

    This obtains user credentials without changing the active account. Follow
    [Google's login procedure](https://docs.cloud.google.com/sdk/gcloud/reference/auth/login).
    Do not export access tokens or substitute another identity to bypass the
    failure.
2. Verify access with fresh, read-only observations using the original explicit
    account and project, then reconcile the lock, original provider operations
    and resource identities as described above. `gcloud auth list` lists the
    tunnel's stored accounts, not the ADC account; neither replaces those
    provider observations. Restored sign-in
    does not restore a failed CtrlDB operation's ownership, approval or authority
    to resume.
3. Remove only the exact temporary grants covered by the reviewed cleanup plan,
    after any cleanup that still requires them. Preserve protected recovery
    assets and held lock/audit records. If authentication still prevents cleanup,
    record each outstanding resource, grant condition and expiry, and any ongoing
    cost. Grant expiry does not establish resource deletion or verified cleanup.
    Reconcile fresh provider inventory after removal before planning a new
    operation.

## Interrupted original VM restart

A restart spans signed host preparation, provider stop/start, post-boot recovery,
and ownership release. A failure can leave the VM stopped, the original host
services stopped, PITR paused, or recovery complete with release still uncertain.
Exit 8 does not identify which of those states holds. The controller preserves
records; it does not automatically compensate or retry ambiguous changes.

1. Preserve the original apply and recovery records, inspection and maintenance
    approvals, exact running/retained forecasts, and all maintenance command,
    power-operation, credential and terminal journals. Investigate every retained
    file even if the generic offline inspection report cannot attribute it.
    A credential issuance result alone does not prove that SSH access or host
    recovery succeeded.
2. Use fresh read-only provider observations to establish the original numeric
    VM and disk identities, power state, exact submitted stop/start operation
    outcomes and environment ownership. Follow the lock and quiescence checks
    above. Do not issue a second stop/start to discover whether the first worked.
3. Preserve the host maintenance and resume journals. A boot fence deliberately
    prevents ordinary automation while maintenance is incomplete. Do not delete
    those journals, manually start the database/PBM or enable PITR to bypass it.
    Successful recovery needs the authenticated host history, verified stored-byte
    recovery evidence, current health and terminal ownership checks together.
4. If the controller signing agent is unavailable, retain the original public
    selection and recover access to that same private key. Loading it into a
    trusted agent restores signing availability only; it does not authorize
    replay or resume of the interrupted operation. A replacement key cannot
    substitute for the enrolled identity. Temporary OS Login certificates have
    separate expiry bounds; reloading the controller key does not renew them.
5. If host recovery appears complete but release is unverified, independently
    check the original cloud lock and terminal records. Keep the operation blocked
    until the complete evidence supports an explicit recovery decision. A host
    completion record alone cannot release ownership.

There is no supported command to take over or resume a failed restart. A second
maintenance operation is also refused after successful completion because
completed-journal rollover is not implemented. Preserve completed records and
use an evidence-reviewed incident recovery procedure; do not edit journals or
renew approval timestamps to make a new invocation pass. See the
[maintenance command reference](commands.md#original-vm-inspection-and-maintenance-consent)
for the supported first-operation workflow.

## Recover from a protected backup into an isolated target

When the server is lost and its second-region bucket is intact, use
[Recover a lost environment](commands.md#recover-a-lost-environment) first. It
deploys a replacement with the restored data. The manual route below is for
cases it refuses, for example a larger database or a backup that CtrlDB did not
create.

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
For a failed disposable apply, run the close review and close first (step 5
above); teardown then deletes only the resources the apply verified creating
and lists each uncertain step as retained for manual investigation.
Recovery of other environment classes after workstation loss still requires
an evidence-reviewed procedure. This runbook must be rehearsed with synthetic data
and the shipped commands before it can count as live recovery acceptance.
