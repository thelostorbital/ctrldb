# Backup access evidence

CtrlDB evaluates a closed permission matrix for the operator, destructive
identity and the two backup writers. It brackets that matrix with complete,
matching observations of the original buckets, IAM policies, deny policies,
writer identities and regional tag bindings. All reads share the original
evidence deadline.

Positive universal denials are proved directly from the original UID-bound
provider policy and matching regional tag evidence. Their rows record
`PolicyBoundDeny` with source `original-policy-and-regional-tag-v1`, without a
simulated `Decision`. This avoids a redundant simulator call for every denied
tuple while preserving the complete matrix and both configuration checks.

Generic unknown IAM decisions for grants and missing-allow checks remain
insufficient. Policy Troubleshooter
[does not fetch regional resource tags](https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access),
so a backup-specific explanation can resolve only these exact cases:

- A positive denial follows from an unchanged original deny rule and the
  bucket's matching regional tag. This is separate from the provider's result.
- For each bucket's own writer, an object-delete grant requires a known allow
  grant and an allowed or unenforced principal access boundary. The original
  own-writer exception must match explicitly. The opposite-class policy's
  missing tag condition must be the exact rendered resource.matchTagId
  expression, and the bucket must have a directly bound, different value for
  the same key.

A resource can have only one directly bound value for a key, and that value
overrides inheritance. See [tag bindings](https://docs.cloud.google.com/resource-manager/docs/tags/tags-creating-and-managing)
and [tag inheritance](https://docs.cloud.google.com/resource-manager/docs/tags/tags-overview).
[Cloud Storage tags apply to buckets, not individual objects](https://docs.cloud.google.com/storage/docs/tags-and-labels).
An exception principal is exempt from its matching deny rule; see
[deny-rule semantics](https://docs.cloud.google.com/iam/docs/deny-overview).

The writer explanation preserves every evaluated resource and policy decision,
including ancestors. Both original policies must match their recorded UID,
etag and complete rendered contents. Hidden or missing policies, additional
unknown deny decisions, unknown allow or boundary states, changed identities or
tags, explicit denial and contradictory responses stop the check. This is not
a general condition evaluator and does not assume that other policies are absent.

Writer explanation evidence retains the provider's original unknown states
alongside the separate policy/tag explanation. Direct universal-denial proofs
do not invent provider states. It does not change IAM, broaden writer exceptions,
extend approval or evidence expiry, or authorize an operation by itself.
Actual storage probes, scheduled backups, DR copying and successful restores
remain separate required checks.
