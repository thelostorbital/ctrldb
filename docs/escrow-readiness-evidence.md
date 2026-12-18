# Credential escrow readiness evidence

`ReadClient.ObserveEscrowReadiness` gathers configuration evidence for the four
reviewed credential destinations and the exact original host request. It reads
inherited IAM roles, audit settings, destination metadata, direct IAM policies,
then the original VM service account and disk attachments.

A reader grant inherited from an ancestor above the project blocks this
observation. Project-level readers are accepted only when every payload-reading
grant exactly matches an explicit, unconditional `trustedProjectReaders` role and
principal in the reviewed manifest. Groups and conditional grants still block.
Incomplete ancestry, missing permissions, changed identities, unexpected
destination settings, cancellation
or expired evidence also block it. Every earlier observation is checked again
for freshness after the final host read. The result binds the full request and
manifest and cannot outlive the original request or any source observation.

The destination names and creation times must come from separately authenticated
creation or adoption evidence. Matching metadata does not prove ownership or
make name-only deletion safe. These observers do not create identities, change
IAM or audit settings, or read and upload secret values.

## Limits before uploading credentials

This evidence does not authorize a host escrow command. The controller must
also verify explicit exposure approval, effective write permissions, the original
host claim and continuous environment ownership before issuing its short-lived
signed permit. The deployment controller gathers fresh readiness for each of
four credential writes and the final verification-only seal. Before issuing a
later permit, it must durably record and independently read back the preceding
step. Renewal never authorizes retry of a consumed step. Provider reads are
independent observations, not an atomic fence.

Audit configuration does not prove log delivery or retention. Secret-version
metadata does not prove recoverable payload contents. Live write, denial,
delivery and recovery checks remain separate acceptance requirements. A
successful local fixture or inherited-policy read cannot establish them.

## Read-only inherited-reader preflight

Run before creating credential destinations:

```sh
ctrldb provision escrow-readers --manifest deployment.yaml \
  --account operator@example.invalid --gcloud /opt/google-cloud-sdk/bin/gcloud --json
```

This reads the project ancestry, IAM policies and referenced roles twice. It
requires permission to inspect every ancestor and role. It does not access
secret payloads or change IAM. JSON uses `EscrowReaderDiagnosticV2`.
`noInheritedReaderGrants` reports literal absence; `trustedProjectReadersCovered`
reports whether all observed inherited readers exactly match the manifest's
trusted project list. Uncovered readers return a failed-precondition exit status
and list blocking role names without principal identities. Missing permissions,
drift, stale or wrongly scoped evidence also fail. Successful output proves only
the observed absence or exact declared coverage of inherited reader grants.
It does not establish effective denial, direct-policy safety, audit coverage,
recoverability or upload authority. Recheck before an approved operation; saved
output is not a permit.

## Read-only escrow audit preflight

```sh
ctrldb provision escrow-audit --manifest deployment.yaml \
  --account operator@example.invalid --gcloud /opt/google-cloud-sdk/bin/gcloud --json
```

This reads the project's audit configuration and every ancestor policy twice.
It requires Secret Manager `DATA_READ` and `DATA_WRITE` logging with no reader
exemption. Denied reads, drift, missing coverage or expired evidence fail closed.
`EscrowAuditDiagnosticV1` reports configuration coverage only, with
`deliveryVerified`, `retentionVerified` and `mutationAuthorized` all false.
Successful output does not prove that logs reach the protected destination.
