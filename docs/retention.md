# Manual retention review

Phase 1 provides `ctrldb retention preview`; automatic enforcement is unavailable.
Manifest `retention.enforce` settings do not schedule cleanup. Storage keeps
growing until authorized maintenance actually completes and billed generations
expire. An overdue candidate is only outside the configured retention tiers and
observed holds; it is not approved for deletion.

1. Save a fresh [retention preview](commands.md#preview-backup-retention-and-storage-capacity-cost)
    for the original deployment. Review every gap and unclassified object. An
    incomplete or refused inventory must not become a cleanup list.
2. Review each active hold with its named owner, including historical prefixes
    and protected time ranges. Preserve provider retention and object holds.
    Confirm the retained recovery points satisfy the required daily, weekly and
    monthly windows; confirm a base and continuous PITR coverage for each window.
3. Verify a recent isolated restore within `verificationMaxAgeDays` and a usable
    protected DR copy. Object names, metadata and transfer completion alone do not
    prove recoverability. Preserve the newest base and its required PITR chunks.
4. Independently inspect live PBM state and active operations through the approved
    private administrative route. Resolve backup, restore or maintenance conflicts
    before choosing individual PBM-managed deletion operations. Record the exact
    candidates, scope and recovery evidence in the maintenance review.
5. Obtain the organization's destructive-maintenance authorization. The preview
    never grants it. Phase 1 does not provide an executable maintenance plan or
    automatic deletion workflow. Do not remove IAM deny protection, weaken bucket
    retention, grant broad delete access, or delete raw GCS objects to make cleanup
    succeed. If the authorized PBM route cannot operate under existing protection,
    stop and resolve that requirement through a separately reviewed workflow.
6. After separately authorized maintenance, inspect PBM's result and take a fresh
    storage inventory. Recheck retained recovery points and PITR coverage. Account
    for noncurrent and soft-deleted bytes; a removed live object does not imply
    immediate billing reduction. Archive before/after evidence privately.

PBM has distinct backup, PITR and combined cleanup commands. Its cutoff-based
cleanup is not CtrlDB's multi-tier policy and does not encode CtrlDB holds. Do not
translate a preview cutoff directly into a bulk cleanup command. Consult the
[PBM 2.15 deletion reference](https://docs.percona.com/percona-backup-mongodb/2.15.0/usage/delete-backup.html)
for the pinned version's behavior before reviewing any operation.

No deletion command is included here because this release has no mechanism to
authorize and verify that maintenance end to end. These steps support manual
review; they do not certify that maintenance is safe or that storage is bounded.
