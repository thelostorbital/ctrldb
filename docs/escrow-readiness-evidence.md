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
