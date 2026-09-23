# Credential escrow readiness evidence

`ReadClient.ObserveEscrowReadiness` gathers configuration evidence for the four
reviewed credential destinations and the exact original host request. It reads
inherited IAM roles, audit settings, destination metadata, direct IAM policies,
then the original VM service account and disk attachments.

A reader grant inherited from the project or its ancestors blocks this
observation, including conditional reader grants. Incomplete ancestry, missing
permissions, changed identities, unexpected destination settings, cancellation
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
signed permit. Provider reads are independent observations, not an atomic fence.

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
secret payloads or change IAM. Conditional reader grants count as blockers.
JSON uses `EscrowReaderDiagnosticV1`; `noInheritedReaderGrants: false` returns
a failed-precondition exit status and lists the blocking role names without
principal identities. Missing permissions, drift, stale or wrongly
scoped evidence also fail. Successful output proves only the absence of
inherited reader allow bindings during that observation. It does not establish
effective denial, direct-policy safety, audit coverage, recoverability or upload
authority. Recheck before an approved operation; saved output is not a permit.
