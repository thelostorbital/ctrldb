# Network creation evidence and cleanup

Network creation records retain the original provider ID, completed insertion
operation and automatically created route identity. A later same-name resource
cannot replace that evidence. If verification is interrupted, the operation stays
blocked and preserves the known original evidence for investigation.

Network cleanup requires the original immutable creation claim/result, the same
held environment ownership, an unexpired approval, and a fresh proof of the exact
compensation permissions. Creation permissions alone do not authorize deletion.
Staged cleanup can use renewed evidence while the original approval and
continuous ownership remain valid; neither renewal extends that approval.
The cleanup intent is written and read back before dispatch. It is single use:
cancellation or an ambiguous response does not permit another delete attempt.

Before deletion, the adapter checks the original insertion, network incarnation,
route identity and dependent resources. It addresses the network by its numeric
provider ID. It then checks the completed deletion operation and independently
verifies that both the network and original route IDs are absent. An API success
response alone is insufficient. Cleanup does not release the environment lock.

Plain caller-supplied creation records cannot authorize deletion. The legacy
compensation entry point refuses deletion of present resources; it can report
already-absent resources. Subnet, router, NAT and firewall cleanup still require
their own proven durable paths before dependent live workflows can be enabled.

For a completed disposable deployment, the separate
[`provision teardown-review` and `provision teardown` path](commands.md#delete-a-disposable-deployment)
loads the apply's verified records and covers its network dependencies in
deletion order. That path requires a completed apply and cannot close the held
lock of an interrupted attempt. Its live acceptance remains outstanding.

This adapter does not enable live CLI apply or automatic recovery. Local tests
and sanitized response-shape regressions do not establish a live end-to-end
provisioning or cleanup pass. If deletion is ambiguous, preserve the intent,
original identities and provider evidence for manual investigation; never delete
records or substitute a name-based command to force progress.

## Namespaced test lifetimes

Run lifetime records can bind an explicit, canonical test VPC identity in the
same project. That identity contributes to the lifetime fingerprint used by
run firewall descriptions and target tags. A different VPC, altered identity,
or an older fingerprint cannot authorize a namespaced run firewall. Legacy
records that omit the network retain their original encoding and authorize
only the legacy test VPC.

Permanent harness IAP/internal firewalls are protected during generic cleanup
selection in both legacy and valid session namespaces. Their exact identities
remain in the serialized cleanup record. This classification does not establish
creation ownership or permission to delete them through another path.

Generic wipe deletion remains disabled: a selection based on names and labels
lacks authoritative creation evidence for the selected incarnation. Numeric
Compute deletion support alone does not satisfy that missing prerequisite.
