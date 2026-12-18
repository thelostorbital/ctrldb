# Read-only permission checks

Use the explicit account and manifest to inspect the permissions needed by a
disposable harness:

```sh
ctrldb test-harness permissions \
  --manifest disposable.json --account operator@example.invalid \
  --gcloud /absolute/path/to/gcloud --initial-permissions --json
```

`--initial-permissions` verifies project-scoped permissions and reports the exact
resource checks that remain deferred until their targets exist. JSON output uses
permission-evidence v3. JSON is a sanitized display, not a canonical execution
artifact. A successful exit means that this initial evidence was
verified; it does not mean every resource permission is granted or apply is ready.
Without the flag, the command requires the complete v2 permission catalogue.

The same flag is available on `test-harness plan`, alongside its required pricing
and output arguments. It produces a v7 saved plan whose review retains every
deferred requirement. Execution still requires fresh step-specific evidence and
independent approval, state and ownership checks. Live apply remains disabled.

Checks use explicit account and project arguments and refresh the ADC identity
and API observations. Bootstrap and harness
permission queries call Policy Troubleshooter through the official Go client
and use its combined allow, deny and principal access boundary evaluation. The returned
principal, permission, resource and condition context must match the requested
tuple. Missing,
inconsistent or unknown grants stop proof generation; failed queries never count
as negative permission proof. Grant the operator's roles directly to the
operator account and without IAM conditions: Policy Troubleshooter may report a
grant through a Google group as unknown when it cannot resolve the group's
membership, and these requests carry no request time, so a time-conditioned
grant is reported as unknown too (live attempt 143 stopped at the DR copy's
`storage.objects.list` check for this reason). Each permission request has a 120-second limit;
the original ten-minute evidence deadline still bounds the whole CLI check.
These bootstrap queries do not retry a refusal or malformed answer; a quota
rejection is retried as described below. Like every provider read, a Troubleshooter request (a POST that only
reads) that Google answers with 500, 502, 503 or 504 is resent with the
identical body at most twice, after 1 and 2 seconds, while its deadline leaves
room; each resend takes a permit from the shared Troubleshooter limiter below.
Resource Manager `getIamPolicy` reads are resent the same way. See the
[Policy Troubleshooter v3beta response reference](https://docs.cloud.google.com/policy-intelligence/docs/reference/policytroubleshooter/rest/v3beta/iam/troubleshoot).

These commands do not enable APIs, grant permissions, create resources or acquire
locks. Denied access, expired observations, a changed identity, cancellation or
malformed evidence produce a nonzero exit and no successful proof on stdout.
Evidence expires; saving or replaying it does not renew approval. Protect output
files because they contain resource and account identifiers.

The coordinator records a fresh, complete step proof with each durable claim.
Deferred requirements cannot appear in that complete proof. After permission
evaluation, it checks cancellation, resource-evidence expiry and current
ownership again before recording the claim. Dispatch uses the shortest applicable
evidence deadline. Maintaining the environment lock does not renew permission to
mutate resources or extend the reviewed approval.

## Backup and escrow policy checks

Backup storage and escrow access checks require evidence for each exact
principal and resource. Escrow, writer grants and missing-allow checks require
complete provider allow, deny and principal access boundary decisions; an
unknown component stops those checks. Escrow exclusion checks separately require
that the writer has no allow grant for the excluded action.

Explicit backup denials use the original UID-bound provider policy and the
current regional protection-tag binding. Only the exact rendered universal
principal rules, literal permissions and `resource.matchTagId` condition are
supported, with the original writer exception excluded where applicable.
These positive proofs have a distinct `PolicyBoundDeny` source and no simulated
IAM decision. Every tuple remains in the matrix, but these rows do not make
redundant Troubleshooter calls. Matching configuration reads still bracket the
matrix. Missing or changed evidence fails. Grants and missing-allow checks keep
their full provider decisions and reject unknown states; no missing allow or
boundary restriction substitutes for explicit denial. See
[backup protection evidence](backup-protection-evidence.md).

Bucket policies are evaluated with exact object condition context where needed.
Secret policies retain exact numeric secret-version context and the verified
project-number mapping. Metadata checks before and after the permission matrix
must agree, within the original evidence deadline. These checks do not read
payloads, prove a backup is restorable, or authorize mutations.

All Troubleshooter readers in one controller process share a quota limiter
keyed by the requested project. It permits at most 15 HTTP attempts in a rolling
61-second window, including each matrix member and every retry. Waiting is cancellable
and counts against the existing command timeout and evidence deadline; it does
not omit checks or extend their validity. Other controller processes and external
applications can still consume the project's quota, so provider rejection remains
possible. A missing permit channel stops the read before the HTTP request.

Every Troubleshooter reader (project, replication, contextual single-permission,
address, router, subnet, disk-label and network-creation readers, the matrix and
the exact-policy backup deny reader) retries only an HTTP 429 quota rejection,
using the identical read request. Live attempt 136 stopped when a project
reader without this retry was refused after 14 of the controller's own requests
in 61 seconds. They
share at most five retry waits per invocation (1, 2, 4, 8 and 16 seconds); a
matrix does not reset this budget for each permission. A provider `Retry-After`
may lengthen a wait only within the shared 31-second waiting budget; an
unsupported value or a wait exceeding that budget stops the read. Other failures
stop immediately, except that the transient 500, 502, 503 and 504 resends
described above happen beneath these readers. Client-library automatic retries
stay disabled. Cancellation,
request timeouts and the original evidence deadline
still apply, and an incomplete matrix produces no successful evidence. These
retries do not change project quotas or make insufficient quota capacity adequate
for a time-bounded permission matrix.

Replication control checks require the same complete decisions for transfer-job
permissions and service-account delegation. They let the provider resolve
condition attributes, repeat the exact permission matrix, and reject changed
results. They do not mint tokens, run transfers, or prove delivery.

## New disk creation

The provisioning provider adapter has a separate creation-specific permission
check. It is not exposed as an apply command yet. It requires a current saved
plan, fresh evidence that the exact disk name is absent, and (for a boot disk)
fresh evidence for the reviewed public image and destination image policy.

It evaluates `compute.disks.create` on the destination project. For
`compute.disks.setLabels`, it evaluates the inherited project policy using the
exact future disk's name, service and type as the condition context. Both checks
must explicitly allow access without a deny and with a principal access boundary
result of allowed or not enforced, twice. It then refreshes disk
absence. Unknown, inconsistent, denied or expired results produce no proof.

This creation-specific inference relies on the supported insert body containing
no child IAM policy or Resource Manager tags: the new disk inherits its project's
policies and tags. Labels are not Resource Manager tags. Principal Access Boundary
rules select Resource Manager resources and their descendants. See Google's
[IAM inheritance](https://docs.cloud.google.com/iam/docs/resource-hierarchy-access-control),
[tag inheritance](https://docs.cloud.google.com/resource-manager/docs/tags/tags-overview),
and [Policy Troubleshooter](https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access)
documentation. The original plan's expiry still bounds the proof.

This path cannot authorize changes to an existing disk. It also cannot reserve
a name, establish creation ownership, replace operator approval, or bypass
provider enforcement at insertion. A conflicting insertion must stop rather than
adopt the conflicting resource. Permission to use a custom image is not inferred
from this public-image path.

## Review validity and observation freshness

New provisioning plans use `ProvisioningPlanV2`. Their review deadline comes from
`spec.policy.planValidity` and is fixed when the plan is compiled. The separate
`evidenceExpiresAt` records the shortest lifetime of the original inventory,
image, image-policy and boot-metadata observations. Compilation still requires
all supplied observations to be fresh and scoped to the manifest.

`provision show` reports both states. A current review with expired observations
is not current provider evidence and does not authorize apply. Provider checks
must obtain new observations, compare them against the exact reviewed identities
and metadata, and use the shortest fresh proof deadline. Rereading provider state
does not move the plan deadline or retain approval across a changed plan.

Existing `ProvisioningPlanV1` artifacts retain their original bytes and expiry;
they are not upgraded or granted extra lifetime when read. Neither plan version
currently grants production mutation authority.

New network reviews include a description marker derived from the manifest,
account, inventory revision, and review time. The exact description is included
in the reviewed insertion body and checked during network readback. It helps
correlate a resource with its creation intent; it does not prove ownership or
authorize deletion. Older saved plans remain readable without gaining this
metadata automatically.
