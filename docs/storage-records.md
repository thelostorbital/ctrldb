# Storage evidence and failed operations

The storage adapter retains private bucket-creation intent and receipt files in
its work directory. The intent is written before dispatch; a receipt requires the
original insert response, including bucket generation and creation time. A later
lookup by name cannot substitute for that response. Preserve these files when
investigating a failed operation, including incomplete files.

An existing intent blocks blind redispatch. Do not delete it to force a retry.
A successful API exit alone does not establish verified creation, and a creation
receipt does not authorize deletion. Bucket generation is an identity field,
not a bucket-delete precondition.

Audit records use create-only writes. Control records use create-only writes or
an exact object-generation precondition; the control-record interface exposes no
delete, bucket configuration or IAM operation. Record access checks the original
bucket identity before and after I/O. These checks are not atomic with an object
request: a detected bucket replacement leaves the outcome ambiguous and returns
no usable record evidence. Investigate before taking further action.

Permission renewal never extends the sealed approval. Expired approval, failed
permission checks, foreign operation names and cancellation stop record access.
Configuration and locking of audit retention carry a metageneration precondition;
they cannot silently retry after a concurrent policy change. Retention locking is
irreversible and requires its own reviewed approval.

New restore and teardown approvals use the lock protocol's canonical `plan-…`
identifier. Older approvals with `restore-…` or `teardown-…` identifiers remain
readable for investigation with their original hashes and deadlines. They cannot
acquire ownership: create and explicitly approve a fresh review to execute.
Preserve the older records; do not edit their identifiers or recompute their seals.
Restore reviews must also include `disableTargetDeletionProtection: true`.
Earlier development reviews without that consent are rejected by current review
validation and must be regenerated before execution. Preserve their original
records for investigation; do not insert the field into an already sealed review.

Bootstrap entry points verify the supplied envelope seal before retaining a
separate copy. They reject missing or altered seals instead of recomputing them.
This integrity check is not approval to execute the plan.

Both V1 and V2 bootstrap readers require every exact field in stored policy and
cost-ceiling records. Missing, null, duplicate or incorrectly capitalized fields,
invalid approvers, malformed policy hashes and negative cost values block seeding.
A malformed record found during the initial read prevents all seed writes;
compatible historical records retain their original bytes. Preserve conflicting
records for investigation rather than deleting or rewriting them to retry.

For staged plans, control-bucket creation and configuration use separate durable
claims and permission checks. Configuration requires the original creation
response; audit handoff and retention checks also preserve the original bucket
incarnation. Interrupted creation evidence remains evidence for investigation,
not a successful result or permission to delete resources.

These adapters do not enable live CLI apply or automatic cleanup. Metadata-reader
verification establishes read behavior only; it does not prove creation,
conditional writes, retention locking or end-to-end bootstrap acceptance.

The private production-lock transport accepts only canonical V2 lock records for
one exact environment slot. It sends one non-resumable multipart upload with an
explicit `ifGenerationMatch` value and CRC32C, disables automatic retries, and
preserves the direct response even when the process fails. Its response validator
requires matching bucket, object, content checksum, new generation and creation
time within the dispatch interval. A subsequent lookup cannot replace missing
original evidence. The [Cloud Storage insert API](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/insert)
provides the object-generation precondition; it does not condition the upload on
a bucket incarnation.

This transport is not connected to live deployment apply. The production
controller still must establish approval, original bucket custody and protection
against replacement, current permissions, spending and cleanup admission, durable
intent, and independent readback before it can use the transport for ownership.
Offline SDK request tests are not proof of live lock acquisition or renewal.

The private lock-write journal publishes an exclusive, synced intent before
calling that transport. The local attempt slot binds the project, bucket, object
and expected generation; changing payload bytes cannot bypass an existing
intent. It checks the original directory and intent file before dispatch and
records the raw response before interpreting transport failure, cancellation,
expiry or malformed provider data. A failed evidence write leaves the attempt
blocked and returns the original bytes for preservation. Do not remove these
records to retry. The resulting submission record still requires independent
provider readback and does not establish lock ownership or safe release.

Independent lock readback uses the successful in-process submission journal.
It checks current object metadata, reads media pinned to the original uploaded
generation, then checks current metadata again. Both observations must match the
original descriptor and first metageneration; bytes must match the canonical
intended record exactly. Account/project checks bracket these reads. Expiry,
clock rollback, changed local evidence, or a competing generation rejects the
observation. A durable readback record is saved before returning the handle.
This verifies the object only: bucket custody, complete deployment admission,
and continuous ownership still require their own checks.

Current-lock discovery requires fresh control-access evidence and the reviewed
original bucket. It verifies unchanged bucket identity/settings around the lock
reads, and unchanged account/project identity around the whole observation.
Absence must be observed twice; present records use a generation-pinned read
between matching current-generation observations. Foreign records, bucket
replacement, changed metadata, malformed evidence and expiry are refused. A held
record remains held even when its lease has expired; discovery never converts
expiry into release or takeover permission.

The private production lock-store adapter composes these readers and writers.
It binds held records to the exact approved plan, step sequence, actor and fixed
approval lifetime. Initial acquisition requires absence or a released record;
renewal requires the same locally acquired lock and the next heartbeat sequence.
It never acquires an existing held record, including an expired one. A stale
expected generation detected before dispatch returns a precondition failure;
this local check alone is not proof of a live provider CAS failure.

An ownership observer queued behind a renewal can consume that renewal's exact
verified proof while it remains fresh. Waiting does not change the proof's
original timestamps or expiry. Later observations and automatic heartbeats keep
the normal renewal schedule, and the deployment binding still refuses any gap
between its previously published proof and the next verified proof.

Every write requires a fresh admission-gate result recorded with the intent.
Release additionally requires that gate to verify terminal records and provider
quiescence for the exact owned acquisition. After upload and object readback,
the adapter rechecks the original bucket and current record and durably records
verification before returning success. A dispatched failure makes the adapter
unusable; its sanitized error retains original response bytes for investigation.
Successful release closes mutation access while permitting final readback.

The concrete complete production admission gate is still pending. This adapter
has no exported production constructor and does not enable live CLI apply.
Synthetic gate/provider tests verify adapter behavior, not live permissions,
spending admission, quiescence or cleanup safety.

The approved deployment acquisition controller preserves ambiguous upload
response bytes across its error boundary, even when local provider journaling
failed. Callers must retrieve that evidence explicitly; normal and debug error
formatting remain sanitized, and error unwrapping exposes only the safe control
failure. Returned evidence is detached from mutable provider buffers. This does
not make an ambiguous acquisition successful or permit retry or lock release.

A private deployment policy reader checks both `manifest-approved.json` and
`cost-ceiling.json` in the original control bucket. It reads both current
generations, verifies generation-pinned content and checks both generations
again inside unchanged bucket and identity observations. Missing or malformed
records, mismatched policy fingerprints or ceilings, replacement, denial and
expiry prevent a successful observation. The fingerprint uses the canonical
approved-policy subtrees rather than the whole manifest. Matching contents do
not prove AP-2 approval history, complete spending admission or cleanup safety;
those remain prerequisites of the production execution gate.

Initial policy uploads also have a private create-only journal. The intent binds
the exact approval, proposed estimate and canonical object bytes before a single
bounded upload. An existing intent blocks another attempt even if its contents
or operation have changed. The original response is retained before interpreting
transport success; ambiguous results never trigger automatic retries. Independent
readback must match the original returned generation and intended bytes between
unchanged current-generation observations. This journal verifies individual
object creation evidence, not completion of the policy pair or authorization to
apply a deployment.

The initial-policy reader can observe an empty or partially seeded pair without
treating it as a completed policy. It checks both records' presence and original
generations twice, inside the same bucket and identity checks. Present records
must exactly match the approved initial bytes and estimate; absence never
permits adoption of a preexisting record. The completed-policy reader continues
to require both valid records.

The private initial-policy store connects these readers and upload journals to
the same acquired deployment lock. It checks ownership and admission around
policy inspection, records admission with each write, and bounds work by the
held lease. The first create requires both records to be absent; subsequent
creates preserve this store's original generations. Matching preexisting records
are never adopted. After an upload, the store verifies the original object's
readback within the admitted custody window, then the controller obtains current
ownership before saving its verification. Any failure disables further use of
the store; dispatched failures preserve the original response for explicit
investigation. The store cannot acquire or release locks
and does not enable public apply.

Lock permissions do not establish policy permissions. Initial seeding separately
checks bucket read access and object read/create access for the exact approved
policy and cost-ceiling names, including known allow, deny and principal access
boundary decisions. It does not require policy overwrite/delete permission.
Original bucket and authenticated identity checks bracket this evaluation;
missing or uncertain access blocks the store before upload.

The concrete bootstrap path now connects original storage custody to one
continuous ownership manager and initial policy seeding. The policy estimate
comes from current provider cost results compared with the exact reviewed cost
consent. Each seed admission binds that estimate to the same live acquisition;
the store independently checks the original bucket, guard and precise object
permissions. The controller consumes both seed records from one verified pair
observation, avoiding duplicate complete inspections under the same ownership
window. A failure stops local renewal and preserves the remote held lock
and investigation records. An uncertain upload is never retried automatically.

The same acquisition can then create the reviewed private network, primary
subnet and restore subnet. Each stage checks the original policy generations
and current cost admission, records its exact request before dispatch, and
verifies the original provider operation, numeric resource identity and
automatic route. The subnet requires the original completed parent controller;
saved JSON or a matching network name cannot replace that custody. Restore-
subnet creation also requires the original primary-subnet controller and fresh
verification of its original operation, profile and route. Changed parent or
child journals invalidate the completion evidence. Failed or uncertain writes
stop the chain and preserve the original responses for investigation without
retry or cleanup.

The connected egress step creates the exact reviewed router and NAT
configuration with the primary and restore subnet ranges only. It retains both
original subnet controllers, checks their original operations and routes, and
records the router request before a single SDK dispatch. Verification binds
the original operation to the router's numeric identity and records runtime
automatic NAT addresses. NAT inventory uses the complete JSON response and a
strict parser; the expected named NAT may have no allocated addresses before
VM creation. Router verification accepts the documented 30-second or 120-second
effective TCP TIME_WAIT default when no override was requested
([provider reference](https://docs.cloud.google.com/compute/docs/reference/rest/v1/routers)).
Those address records are dependencies of that
original router/NAT, not authority to delete independently discovered
addresses. Denied, uncertain or replaced resources stop the chain and preserve
investigation evidence. New reviews include a router ownership description;
older reviews remain readable but must be regenerated before entering router
creation.

This internal integration does not enable CLI deployment apply. The remaining
network resources, host provisioning, terminal records and verified quiescence
must be connected before the complete workflow can be enabled. Concrete release
remains refused.
SDK-boundary fixture tests establish local integration behavior, not live GCP
acceptance.

## Read-only live insertion compatibility check

`TestLiveSDKControlBucketReadback` checks a separately recorded original control
bucket insertion against current provider metadata. Set `CTRLDB_VERIFY_SDK_PATH`
to the selected gcloud executable and `CTRLDB_LIVE_CONTROL_CREATION` to a private
JSON file containing `Account`, `Project`, `ProjectNumber`, the original
`Request` and `Response` objects, and RFC 3339 `DispatchedAt`/`ReceivedAt` times.
Keep that file outside the repository and never include credentials.

The test uses the production insertion-response parser and compares two current
SDK metadata reads with the original generation and settings, bracketed by
account/project checks. It creates or modifies nothing. This verifies response
compatibility and observed identity; it does not import creation custody, renew
the original admission window, or authorize writes or cleanup.

Set `CTRLDB_LIVE_CONTROL_LOCK_ENVIRONMENT` to the original request’s environment
label to also evaluate get/create/delete permissions for that exact lock-object
name. Bucket generation/settings and account/project observations bracket these
IAM decisions. The delete permission is required for generation-conditioned
overwrite; the test does not delete an object or acquire a lock.

Control access discovers one pinned SDK runtime and obtains fresh identity
snapshots before and after the bucket/permission checks. Permission checks
share one SDK process for a bounded
group of exact requests. Every response must match its requested tuple and
provide known allow, deny and principal-boundary decisions. A missing, failed
or mismatched row invalidates the entire group; no partial evidence is used.
Grouping does not cache decisions or extend approval or freshness deadlines.
Current lock readback also uses two fresh identity snapshots through its pinned
SDK runtime, bracketing the original bucket and generation-pinned object reads.

Initial ownership discovery and any supported single-use acquisition preparation
complete before the new acquisition timestamps are sealed into durable intent.
Preparation performs no mutation. It binds the original predecessor generation
and every semantic draft field; only the unwritten acquisition, heartbeat and
lease timestamps and their self-hash may be finalized afterward. Its original
context and evidence/approval deadlines remain binding. Cancellation, expiry,
changed scope or an intervening store read invalidates it. It cannot prepare
a renewal or take over a held lock. The write journal preserves the admitted
draft and preparation interval as forensic evidence, never reusable authority.

Stale supplied input is still refused before
discovery, approval/admission deadlines remain fixed, and the subsequent write
and readback retain their 120-second call window. This does not renew an
existing holder or permit taking over an expired held lock.

Renewal uses a separate single-use preparation under the exact currently owned
record and generation. Slow admission completes before the new heartbeat is
sealed, but the original lease and authorization must remain live throughout
preparation, dispatch and verification. Only the heartbeat, lease and self-hash
may change after preparation; acquisition identity, acquisition time and the
next sequence remain bound. Expiry or cancellation invalidates the preparation,
even if the caller supplies a new context. This cannot revive expired ownership.

## Original deletion-guard readback

`TestLiveSDKDeploymentDeletionGuard` is an opt-in read-only check. Set
`CTRLDB_VERIFY_SDK_PATH` to the explicit SDK executable and
`CTRLDB_LIVE_DELETION_GUARD` to a private JSON file containing `Account`,
`Project`, `ProjectNumber`, `PolicyID` and the original provider policy response
as the `Original` object. Never commit that file or include credentials.

The reader requires two unchanged reads of the original project-attached policy,
including its UID, creation/update times, etag, annotations and exact rules.
The supported rule unconditionally denies bucket and project deletion to all
principals, without exceptions. Conditional or additional rules are refused.
Account and numeric project identity bracket the reads; expired or regressing
observations return no evidence. Each side obtains a fresh SDK identity snapshot
(account, effective configuration, supported SDK version and authenticated
project response) in one pinned process. Configured alternate credential sources
or impersonation are refused. CtrlDB does not retain these identity results or
credential material; authentication uses the existing SDK credential store.

This check neither creates nor modifies a guard. Policy readback does not prove
propagation, effective denial for every principal, protection of policy
administration, original creation custody, or permission to mutate a bucket.
The combined guarded control-access reader adds explicit deletion-denial
checks for the current actor on the exact project and control bucket, together
with the required lock-object permissions. Lock-object deletion uses a direct
Storage `objects.testIamPermissions` GET for the authenticated caller and exact
lock name. Its positive response is recorded separately in
`DeploymentControlAccessV2`; an absent permission or failed read stops admission.
This permission preflight does not authorize deletion or replace Storage's
enforcement on subsequent conditional writes. The remaining IAM checks retain
complete provider decisions. Original guard and bucket reads bracket both the
permission matrix and the direct Storage check. Each identity snapshot reads the exact guard
in the same authenticated SDK process; identity results are never reused across
the two sides. This reduces process overhead without extending deadlines.
Missing allow grants, unknown decisions, drift,
expiry or missing original creation custody cannot satisfy guarded admission.
Subsequent lock observations preserve that original guard binding and read it
before and after the bucket/object checks, including post-write verification.
A changed or unavailable guard prevents a successful observation; a partial
binding cannot fall back to an unguarded read. These checks retain the original
permission-evidence deadline.
This remains a prerequisite, not permission to create or acquire a lock.

Guarded admission assumes trusted organization/IAM administrators preserve the
guard and relevant protection during an active operation. CtrlDB detects
observed changes and stops, but cannot prevent a privileged administrator from
changing protection between checks and a write. It does not claim immutable
policy administration or proof of effective denial for every principal.
Original creation custody, spending and cleanup readiness remain separate
requirements before mutation.

For the read-only control-bucket check, setting both
`CTRLDB_LIVE_CONTROL_LOCK_ENVIRONMENT` and `CTRLDB_LIVE_DELETION_GUARD` also
brackets the permission matrix with unchanged original guard reads and requires
explicit denial of project/bucket deletion for the selected actor. This verifies
provider response compatibility and observed enforcement; it does not create a
lock, import production custody, or waive the trusted-administrator boundary.

The next connected step reserves the reviewed private IPv4 address in the
original primary subnet. It retains the original router and subnet controller
handles, verifies their provider identities and records an intent before one
regional address insertion. Verification requires the original operation and
numeric address identity, the exact private address, and an unused `RESERVED`
reservation. A lost response or failed readback remains an incomplete operation;
there is no automatic retry or deletion. New address reviews include ownership
metadata; older reviews remain readable but require regeneration for insertion.
This internal integration does not enable public provision apply or establish
live creation, host connectivity, or cleanup acceptance.

The connected prerequisite factory can then create the two reviewed keyless
service accounts for the host and independent DR transfer. Each account has its
own intent and original create response; numeric readback must match that
response, with no user-managed keys or direct IAM bindings. The transfer account
retains the original host account as a verified predecessor. IAM create is sent
once; an uncertain response does not authorize a retry or namesake adoption.
Saved reviews without exact identity bodies require regeneration. Scoped grants,
VM attachment and live creation/cleanup acceptance remain separate unfinished
steps; this integration does not enable public provision apply.

The original account pair can next enter the reviewed administrative firewall
step under the same continuous owner. It targets only the original host account,
allows IAP's source range on TCP 22, and enables logging. Creation sends the
original network's numeric ID; verification binds the returned global operation
and numeric firewall ID to the exact reviewed rule and unchanged dependencies.
Denied permission, a changed predecessor, or a broader rule stops the sequence.
Uncertain results remain journaled for investigation without automatic retry.
New reviews include firewall ownership metadata; old reviews remain inspectable
but require regeneration before insertion. This internal connection does not
establish live IAP/TLS connectivity, safe firewall deletion, VM provisioning,
or release readiness. Public provision apply remains disabled.

The same internal provisioning sequence can continue from the original firewall
through separate boot- and data-disk insertions. Each step journals its request
UUID, predecessor digest, exact response and receipt time. It rechecks reviewed
permissions and absence, verifies the boot image's numeric identity, polls only
the returned zonal operation, and verifies the original unattached disk by
numeric ID. The data-disk step also rechecks the original boot disk. Failed
readback retains completed-operation evidence without granting completion or
cleanup authority.

The original disk pair can continue into one reviewed private VM insertion under
the same owner. The request binds the original numeric disk, network and subnet
identities, the reserved private address and the original host service account.
Preparation rechecks machine shape, absence and resource-scoped permissions,
then observes boot metadata last. Its three-minute evidence lifetime still bounds
dispatch, including the final ownership check; expiry refuses the VM insert.
Verification binds the returned operation and numeric VM identity
to the exact configuration and original disk/address attachments. Concurrent
attempts and replay are refused; uncertain outcomes retain records for
investigation. VM metadata permission reviews now require the exact future VM
context; older project-context reviews must be regenerated.

Host grants, activation and live VM attachment/cleanup acceptance remain
unfinished. Public provision apply remains disabled.

The internal VM continuation can create a dedicated host observer role containing
`compute.instances.get`, `compute.disks.get`, `storage.buckets.get` and
`storage.objects.get`. Its reviewed project binding limits compute reads by
service, type, zone and the exact VM/two disk names. Storage reads are limited
to the manifest control bucket metadata and `locks/<environment>.json` in that
bucket; this role grants no storage listing or writes. Plans made before these
control reads were included must be regenerated. The grant enables observation;
it does not by itself establish exclusion between host automation and an
operator. The controller refuses an existing role or host project grant,
preserves unrelated
project bindings, and uses the observed policy etag and a bindings-only update
(with policy version) so audit settings are not overwritten. It rechecks the
original role immediately before the write, then verifies the returned policy,
effective compute/bucket permissions and original VM/disk identities. The binding
record explicitly leaves exact lock-object access for the host-command preflight.
Before each deployment SSH command, a fixed read-only preflight reads that object
as the attached VM service account. It checks the numeric VM/project identity,
zone and service account, and brackets the object read with original bucket
generation/creation-time checks. A failed or ambiguous read prevents the host
command from starting. The certificate intent records the exact preflight target;
each stage revalidates it against original custody. Credentials stay in VM memory
and preflight diagnostics contain no provider response. Unknown outcomes
remain incomplete; neither retry nor cleanup is inferred from matching state.
This does not yet establish live host installation or enable public apply.

Scheduled backup dispatch and health canary writes acquire the same native host
exclusion gate before freshly observing the original environment control lock.
Held, missing, replaced or ambiguous lock state refuses the write. The gate stays
held through backup command outcome recording, including uncertain outcomes;
following a long-running backup does not retain it. Scheduled intent, dispatch
and terminal records are create-only and sync their containing directory.

The native `inspect-automation-quiescence` command passes that same gate and
checks every scheduled attempt for a matching completed record, bracketed with
fresh PBM configuration and operation-lock reads. An older unfinished attempt
cannot be hidden by a newer success. The normal current PITR worker is allowed;
other or ambiguous PBM work is refused. This command performs no repair or
cleanup and grants no cloud ownership. A controller must already hold the
original environment lock before requesting quiescence and retain it until its
mutations are verified. Pinned SSH transport binds the response to the original
signed boot grant, enrollment key, control bucket, VM identity and PBM config.

Restore host sessions retain
`restore-host-session-<operation>.storage-protection.json` before issuing the
copied-storage permit. The `RestoreCopyProtectionV1` record contains the observed
temporary bucket and the copied object identities; the permit's protection
digest hashes these exact JSON bytes. This exclusive, durable record participates
in the session's unchanged-journal checks. A missing or unwritable record stops
permit issuance. Retain it with the copy and host receipt journals after target
cleanup. It records historical rehearsal evidence; it does not establish that
the original protected backup files remain available now.
The internal disk-growth recovery reader requires this record, matches its exact
bytes to the signed storage permit, and includes it in subsequent custody
checks. Older rehearsals without the record cannot satisfy that recovery gate.
The reader also retains the original copy listing, verified destination list,
and each copy intent/result. They must agree on the reviewed source namespace,
metadata generation, destination generations, sizes and CRCs, with successful
dispatches under the rehearsal's ownership before the storage permit. Missing,
reordered, oversized or contradictory copy records fail the gate. This traces
the restored bytes to original source object generations for a separate fresh
availability check.
The recovery reader also requires the source bucket's original intent, response,
verification attempt and verified result. Its generation and creation time must
agree across the original provider response and verified descriptor, under the
approved creation request and recorded ownership. The generation must also match
the rehearsal review. These files
remain in the original deployment's custody checks; a status summary cannot
replace them. The descriptor identifies the bucket for fresh reads and does not
by itself prove current protection or backup availability.

The internal disk-growth availability reader brackets a generation-pinned PBM
metadata read with two fresh storage observations. Every rehearsed file under
the selected backup must remain live at its original generation, size, CRC and
creation time. Metadata must identify the same backup, source member and full
last-write timestamp, with dump and oplog paths inside that backup. Rehearsed
PITR chunks must cover the verified restore point without a timestamp-increment
gap. The required file and bucket observations must remain unchanged across
both reads; unrelated new backup objects may appear. The evidence expires at
the earlier of the read window or rehearsal-age limit. Current protection,
permissions, cost review and mutation admission remain separate prerequisites.
Recovery storage observations use a dedicated live-prefix reader with the same
20,000-object and bounded-response limits as rehearsal listing. It checks the
original bucket identity before and after each paginated list. Noncurrent and
soft-deleted versions are outside this observation; retention preview continues
to inventory those states separately. Only original content identities enter
availability evidence; current retention and access protections require their
own checks.

Historical growth protection inputs also recover the original backup tag key
and distinct home/DR tag value IDs from the completed deployment records.
The reader checks each tag's reviewed class, original parent, exact dispatch
body and matching successful verification records. Current names cannot
replace those IDs. These historical identities still require fresh provider
protection and effective-permission observations before growth admission.
The corresponding writer reader binds the original host and transfer account
IDs to their create responses, exact dispatch hashes, keyless readbacks, and
successful verification records. The transfer record must reference the
original host creation evidence and host readback. Distinct account IDs are
required; historical checks do not establish current account status or IAM.

The growth protection reader reconstructs both original deny-policy UIDs,
checking their dispatched policy templates, original tag bindings, creation
windows and verification records. It uses the resulting original configuration
request for the existing read-only backup configuration and permission-matrix
observer. Returned evidence is bound to the source records and request, starts
at the outer read boundary, and expires no later than the access observation.
Changed records, stale or mismatched access evidence, cancellation and clock
regression reject the result. This gate does not issue a growth permit or
replace recovery availability, host readiness, cost review or approval.

Disk-growth cost preparation has a separate quantity projection for existing
infrastructure. It validates the original plan at its original approval time,
keeps the planned boot disk and machine shape, and uses the supplied current
data-disk capacity plus an explicit positive increment. It does not extend the
old approval or assert that resources are absent. The pricing-shape reader
checks the current account/project and two matching machine-type observations,
bound to unchanged source records and a fresh read window. Current disk custody,
prior-growth lineage, fresh prices, all other deployment cost groups and
spending admission still require separate validation.

The infrastructure cost component prices those quantities using a current,
scoped Compute catalog and the actual seconds in the requested UTC calendar
month. Its receipt retains all four current-capacity quotes and the separate
expansion quote, original operation/source bindings, conservative micro-unit
amounts, and the earliest shape/catalog/month expiry. It explicitly remains
an incomplete deployment estimate; the other ten groups and cost admission
must be bound before it can contribute to a growth authorization.

Growth service-cost evidence covers the explicit Logging/Secret Manager and
Monitoring workloads for the same UTC calendar month. It requires all seven
rates from three scoped, fresh catalogs, including rates for zero-use products,
and preserves each quote with the workload and original source binding. The
initial replica minimum includes all four recovery secrets, the application CA
and every application credential sink in each configured location. A forecast
covering recovery escrow alone is refused. This remains a minimum only; current
secret versions and future workload coverage still require validation. The two
subtotals remain partial groups, with no authority to spend or expand a disk.

The internal secret-inventory parser counts every enabled and disabled version
replica, including versions whose scheduled destruction time has passed but
whose provider state is still disabled. Only confirmed destroyed versions are
excluded. It checks the supplied original secret identity, exact replica regions,
version identities, states and timestamps; duplicates, unknown fields and missing
billable replica metadata are refused. Inventory hashes normalize version order,
replica order and project-ID aliases. This parser alone proves neither complete
pagination nor freshness; the bounded provider observation and forecast binding
remain required before its counts can authorize a cost decision.

Growth's historical-basis loader now includes every recovery and application
secret's original intent, create response, verification attempt and verified
result before freezing the source digest. It matches the exact planned request,
original approval/ownership, successful transport, bounded timestamps, original
VM dependency and provider creation metadata. Missing, changed or inconsistent
records block review. These identities establish historical custody only; fresh
secret/version reads establish the current billable-version floor separately.

The growth secret observer now reads metadata and every version twice for all
original secrets, with authenticated project checks before and after. It refuses
identity, metadata or version drift, failed reads, cancellation, expiry, backward
clock movement and changed source records. Its receipt records the complete
billable replica count and supports a forecast floor at least as large as both
that count and the original deployment minimum. The provider adapter uses
unfiltered, unlimited SDK pagination and never accesses version payloads. Binding
this receipt into the monthly-cost approval path is mandatory: the priced
active-version replica forecast must cover both the observed count and original
deployment minimum. Cost review refuses missing, stale, mismatched or replaced
secret evidence. Binding can shorten the monthly receipt lifetime but cannot
renew its quotes or change its amounts. It does not by itself establish complete
coverage of future workload.

Growth network-cost evidence separately prices network-log generation, storage
and retention, plus explicit NAT VM time, external-IP time and processed bytes.
The NAT inventory reader resolves the original router from successful creation
and verification records, matches the planned request and the VM's original
network custody, and rechecks that exact router twice. Authenticated project
checks bracket two canonical allocation inventories. Both in-use and unused
allocations contribute to the conservative address floor; errors, replacement,
drift, stale evidence and changed source files stop observation. The reader does
not access or mutate database data. Monthly cost review and execution repricing
require this inventory to be bound to the exact priced external-address count.
Missing, stale, replaced or insufficient evidence is refused. Binding preserves
quoted amounts and can only shorten validity. All original router records enter
the historical source digest before any observations. This cost evidence alone
does not authorize growth. See
[Cloud NAT pricing](https://cloud.google.com/nat/pricing) for address and gateway
billing dimensions.

It derives the router and audit-log regions from the original plan and requires
all six fresh scoped rates, even for zero traffic or log usage. Idle allocations
still incur forecast charges. Receipts retain the router request and monthly
assumptions; actual allocations, restore concurrency, internet transfer and
complete workload coverage remain separate checks.

Growth storage-cost evidence requires an explicit full-calendar-month forecast
for every original bucket. It prices live, noncurrent and soft-deleted bytes
plus Class A and Class B operations with fresh regional Standard storage rates.
Missing buckets, extra buckets and missing rates (even at zero usage) refuse the
subtotal. Each receipt preserves the original profile and per-bucket quantities;
inventory, future backup growth and retention tails remain separate coverage
checks before a complete deployment estimate can authorize growth.

Growth copy-cost evidence binds total monthly transfer bytes to the original
home backup and independent DR bucket profiles. It requires a fresh scoped
route rate even for zero bytes, rounds charges upward and preserves the quote
and earliest expiry. Byte totals are not multiplied by month duration. Bucket
operations, retained copies and backup-growth coverage remain separate costs
and checks; this subtotal does not authorize a copy or disk expansion.

Growth internet-cost evidence requires the original router's explicit Premium
tier and fresh rates for every supported internet destination, including zero
traffic. It uses the maximum destination charge for total monthly outbound
bytes and retains every candidate quote. NAT processing and private transfer
are separate groups; coverage of forecast NAT outbound bytes is required when
combining the full monthly estimate.

Growth audit-archive evidence binds the original audit profile to explicit
monthly Archive billed states, Class A/B operations, retrieval bytes and an
early-deletion cohort with its remaining billable duration. All five rates
are required, including zero-use rates. It preserves quantities and fresh
quotes without asserting lifecycle transition timing or retained inventory;
Standard storage and complete retention coverage remain separate checks.

Growth restore-capacity evidence prices the original host shape with the
proposed expanded data disk. Each forecast run includes its full VM lifetime
and disk cleanup delay, even beyond the monthly window. The receipt embeds
the corresponding primary infrastructure estimate and all four per-run quotes;
zero runs still require rates. Restore network/storage/service charges, NAT
coverage and actual cleanup remain separate requirements.

Growth compute-transfer evidence binds explicit monthly private traffic to the
original home subnet region. Directed regional routes retain both outbound and
inbound endpoint charges; interzone traffic has its own rate. Route ordering is
canonical, duplicate or unrelated routes refuse, and explicitly empty routes
still require the interzone rate. Zero traffic requires every listed route's
rates. Routing eligibility and complete traffic coverage remain separate checks.

Growth workload-consistency evidence binds the monthly component assumptions
before pricing is combined. Both backup buckets must cover starting retained
bytes plus all forecast new bytes for the full interval, with minimum writes
and a DR copy of those new bytes. Internet bytes must cover NAT outbound bytes,
and NAT VM time must cover the primary plus full restore lifetimes. Component
intervals and the original escrow replica floor must agree. The canonical
receipt preserves all assumptions; measured inventory, complete workload
coverage and cost authorization remain separate requirements.

Growth monthly-cost evidence prices all eleven groups from one canonical
workload, source, month and set of scoped current catalogs. Restore pricing
shares the exact primary infrastructure receipt. The baseline includes the
supplied workload, including restores with expanded data disks; the separate
increment covers permanent disk expansion only. Each group appears once in
the sum, all original receipts remain attached, and the earliest component
expiry bounds the result. Complete observed workload coverage and spending
admission are still required before this estimate can authorize growth.

Growth cost-review proposals bind the exact private monthly receipt and a
separately scoped permanent-disk increment receipt by SHA-256. The review
checks source, sizes, month, amounts and receipt integrity, enforces the
original monthly ceiling when enabled, and refuses observations older than
five minutes. Its lifetime cannot exceed the price deadline, month end or
thirty minutes from observation. Preparing these proposal bytes does not
establish workload coverage or replace execution-time repricing and approval.

Growth cost comparison requires a current growth approval, both exact saved
receipt hashes and a fresh in-process monthly estimate. Saved bytes establish
consented assumptions only. Source, month, sizes and canonical workload must
match; baseline, disk increment and total may not exceed their approved amounts.
The comparison also enforces the original monthly policy and keeps the earlier
of approval and fresh-price expiry. Its receipt explicitly leaves execution
admission unestablished pending the other growth checks.

Growth workload checks also retain the original daily backup time, jitter and
PITR configuration. A full-month forecast must include at least one base backup
per calendar day and a nonzero PITR byte estimate when PITR is enabled. Calendar
days are counted exactly, including leap years; the original approval is used
only to validate configuration. These are minimum forecast requirements, not
predictions of successful runs or sufficient byte/operation coverage for manual
work, catch-up, object splitting or retained historical generations.

Growth's historical identity reader also binds control and audit buckets to
the original apply's creation envelopes, direct provider responses and verified
readbacks. Verification must precede deployment completion, and project numbers
must match the source deployment. Exact creation bytes enter the source integrity
checks. These identities are inputs for fresh storage observations; they do not
establish current retention, complete retained-byte coverage, or write authority.

The retained-storage reader has an explicit `requireSoftDeleted` mode for cost
coverage. It requires a successful, fully paginated soft-deleted-object listing
even when the current policy duration is zero. Unsupported, denied, or failed
listings return no complete observation. Ordinary retention previews continue
to report disabled-policy soft-deleted scope as unknown. A disabled policy alone
cannot establish zero retained bytes: [existing soft-deleted objects retain their
previous duration](https://docs.cloud.google.com/storage/docs/use-soft-delete),
and the [listing API requires a soft-delete policy](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/list).

Growth retained-storage evidence resolves all four original bucket incarnations
before recording the source digest. It brackets two complete inventories per
bucket with project-identity reads and rejects drift, cancellation, expiry or
changed source records. Every prefix and retained generation contributes to the
capacity floors, including held objects. Standard capacity is counted separately
for live, noncurrent and soft-deleted objects; Archive is supported only in the
audit bucket. Other storage classes stop the check. Forecasts must cover every
observed billed state and all retained home/DR bytes in their starting totals;
future backup bytes remain additional workload assumptions. This evidence grants
no deletion credit and does not establish complete future workload coverage.

A growth cost proposal now requires retained-storage evidence attached to its
exact monthly receipt. The binder rechecks the receipt's priced workload against
observed capacity floors, preserves all quoted amounts and clips validity to the
earlier inventory expiry. It copies evidence into the receipt so later input
changes cannot alter consent. The proposal rejects missing, stale, mismatched or
replaced observations. The monthly read path obtains complete storage evidence
before quoting, and execution-time cost comparison requires fresh coverage of
the same approved workload. These checks still do not confer mutation authority
or prove every future workload assumption.

The growth historical-basis loader reads the completed apply, signed restore
rehearsal, backup protection records, all four original storage identities, and
the original host enrollment and signed activation records before fixing the
source digests. The activation must match the original VM, disks, control bucket,
manifest and enrollment key; its expired installation window is not renewed.
Later checks may re-read those records, but
adding another dependency or changing/removing any recorded byte invalidates the
basis. The restore's original verification-age limit remains in force. This
loader establishes a consistent historical input set; fresh provider, host,
cost, permission and ownership checks remain separate requirements.

Original-VM maintenance can read that same historical basis only for a reviewed
running stop or restart whose predecessor is the completed first deployment.
The maintenance reader independently binds the original VM, boot/data disks,
volume, enrollment, completion and signed restore rehearsal to the canonical
maintenance review. A separate read-only provider observation rechecks the
rehearsed backup files and PITR chunks in their original bucket, compares every
selected object's size and CRC in the original DR bucket, reads the exact DR
metadata generation and checks its SHA-256, and checks the current home/DR
backup protection and access matrix. The DR listing is read before and after
the metadata body; selected generations must remain stable. All reads must
match the frozen source and rehearsal, and the earlier evidence expiry bounds
the observation. Other DR objects are compared using provider metadata rather
than downloaded bytes. This proves availability only through the rehearsed
restore point; stopping a
database additionally requires the current base/PITR, host, VM, recovery,
pricing, approval and continuous-ownership checks. Later disk growth and VM
maintenance require their own verified predecessor chain.

A separate internal current-route selector compares a host-observed completed
scheduled backup and paused PITR window with one home-bucket inventory. It
parses the PBM metadata object, matches the backup operation, times, write
timestamps, size, storage and source member, requires the referenced dump and
oplog objects, and checks object-level chunk continuity/count/bytes through
the exact indexed timestamp increment. The first bridge object must retain the
generation and CRC in the controller's byte-verification receipt. Its result
retains that exact end increment and the host input and byte-receipt digests.
An internal provider reader brackets home and DR inventories around exact-
generation metadata reads, matches the selected route in both buckets, and
rechecks home after the DR reads. The host input and byte receipt still need an
authenticated maintenance transport; other backup/chunk bytes and a current
isolated restore remain unproved. This reader gives no service-stop authority.
`VerifyClaimedOriginalVMMaintenanceRouteBytes` adds a bounded read-only check
for every selected base, oplog, metadata and PITR object in that current route.
It streams each exact home and DR generation through the existing size/CRC32C
hasher, compares the independent SHA-256 results, enforces the caller's total
download cap and a short deadline, then reselects the route to reject changed
object generations. The receipt stores digests and counts, never payload bytes.
The caller-supplied host point and bridge receipt remain unauthenticated in
this diagnostic. It does not prove a current isolated restore, hold protection,
guest state or approved ownership, and does not permit a service or VM stop.

The controller can now sign one fresh maintenance owner request with the
original enrolled Ed25519 key, using a domain-separated message. The host-side
envelope verifier reads the key from the original enrollment, checks its
independent pin, requires canonical envelope and request bytes, and rejects
expiry or changed signatures. A fixed pinned-SSH read-only command carries one
envelope to the original host; it verifies current boot custody and the live
owner twice, then returns a short observation bound to the request and original
authorization. The controller dispatch, host recovery proof and service-stop
lifecycle are not connected yet. A successful SSH exit or observation cannot
authorize shutdown.
The controller's signed exchange guard now issues that request only inside a
continuously observed approved-owner stage; its callback still must perform
the fresh provider and host checks before any future effect.
A read-only provider adapter can carry that signed request through a second
original-VM IAP connection. It freshly rechecks numeric project identity, the
OS Login profile and independently pinned SSH host key before dispatch, then
brackets the short host reply with the same checks. The adapter itself does not
start a maintenance session or prove the current backup route recoverable.
An owner-bound inspection now composes fresh cost/recovery/compute/backup-ledger
admission with that signed host read in one continuously monitored owner stage.
Its expiring receipt records both input digests and the final owner evidence;
it remains read-only and cannot be passed as a service-stop permit.

For an original running VM, a separate read-only Compute observation fetches
the numeric instance twice around the existing numeric VM/boot/data capacity
and attachment reader. Both instance reads must retain the original identity,
machine type, running state, deletion protection, two non-auto-delete disks and
unchanged provider representation. Disk incarnation, creation time, size, type
and attachment are checked independently by the bracketed capacity reader.
The earlier observation expiry limits this evidence. It does not establish
guest health, current recovery protection, approval or permission to stop.

The growth review assembler combines the frozen historical basis with fresh
numeric-ID disk capacity, rehearsed backup/PITR availability, matching backup
protection and the retained-storage-bound monthly estimate. It produces the
canonical `DiskGrowthReviewV1` consumed by the existing approval parser and a
separate evidence-digest receipt. The earliest supporting expiry bounds review
validity. The original-volume path rejects an already-expanded data disk;
subsequent expansion requires the still-pending verified prior-growth chain.
Assembly does not grant ownership, provider resize or guest filesystem authority.

`ReadClient.ReviewDiskGrowth` provides the read-only preview entrypoint. Options
must explicitly bind account, project, completed apply, verified recovery,
new operation and larger size. `DiskGrowthWorkloadInputV1` carries `schema`,
`account`, `project`, `applyOperationId`, `month` and the complete typed `workload`.
Whitespace and key order are accepted; unknown, duplicate, aliased, omitted or
null quantity fields are rejected rather than defaulted. Month and workload
consistency are checked before provider observation. The bounded pipeline reads
monthly cost/retained coverage, protection, available recovery and disk capacity,
then assembles the review. Failure, cancellation, clock reversal, changed source
records or expiry stops the sequence. Returned review, evidence and both forecast
receipts are detached copies. The entrypoint does not write an approval or acquire
ownership. The CLI exposes review and local consent; execution remains pending.

The internal growth permission reader evaluates `compute.disks.resize` twice
against the approved data disk's numeric ID, with two fresh attachment/capacity
observations for the approved VM, boot disk and data disk. It bypasses IAM read
reuse and requires matching, fully known allow, deny and principal-access-boundary
decisions. Its private receipt binds the approval hash and expires at the earliest
approval/capacity deadline or one minute from observation. Cancellation, clock
regression, unknown decisions and any target/capacity mismatch reject the receipt.
This proves only the permission and attachment/capacity portion of admission;
historical custody, recovery, cost and guest-volume checks remain necessary.
The method-specific permission is documented in Google's
[Compute Engine audit reference](https://docs.cloud.google.com/compute/docs/logging/audit-logging?hl=en).

The internal cloud admission observer matches the complete approved deployment,
volume and recovery identities to the frozen original records before observing
the provider. Saved forecast hashes select the exact approved workload. It then
refreshes monthly pricing and retained-storage, secret-version and NAT-allocation
coverage, backup protection,
recovery availability, disk capacity and resize permission. The rebuilt review
must match consent except for separately checked cost evidence and observation
times; refreshed costs cannot exceed the approved amounts. All observations must
start during this run, and the receipt expires at the earliest component or
approval deadline. Errors stop subsequent reads. The detached receipt explicitly
marks execution admission as unestablished because guest inspection and live
ownership are checked separately. Cost admission validates the exact approved
forecast and observed resource floors; it does not guarantee future bills.

`hosttransport.InspectVolumeGrowth` is the read-only guest preflight for the
approved old capacity. A separately pinned SSH session checks unchanged original
preparation records, absence of this growth operation's intent/result, the
persistent mount unit, original filesystem UUID, whole-disk attachment and exact
old block-device/XFS size. Repeated mount and geometry observations must match;
an unsupported final allocation-group tail is refused before cloud resize. The
inspection creates no files and issues only the geometry-read ioctl. Its opaque
result binds the complete growth request, including the proposed larger size,
and expires within one minute or the request deadline. Failed commands and
interrupted sessions produce no usable inspection. This transport primitive
is now bound by the GCP guest adapter to the original VM and volume. Fresh
project identity, OS Login profile and numeric-VM host-key observations precede
the pinned IAP/SSH connection. Its private receipt binds approval and source
hashes and expires no later than the SSH credential, provider pin, profile or
guest inspection. Replaced keys, profiles, sources and expired evidence are
refused before a usable result is returned.

The process-local disk-growth execution gate now implements the resize journal's
revalidation interface. It refreshes cloud admission, obtains a new bound guest
inspection, then runs the native host automation quiescence check through a
fresh pinned connection. The original signed activation and PBM storage
configuration bind that check to this host. Incomplete backup dispatch records
or unresolved PBM activity refuse admission. The combined receipt includes all
three observations and expires at their earliest deadline, with native
quiescence valid for at most 30 seconds. The gate is consumed even on failure
and cannot be reopened from saved JSON. The existing resize journal
separately enforces continuous ownership and a final exact old
capacity check before dispatch. The controller retains ownership throughout
provider resize and filesystem verification. This integration has local fixture
coverage; live successful disk expansion remains unverified.

The disk-growth login admission reader checks the full current original VM
configuration twice before a certificate signing attempt. That includes
its attached service account and reviewed boot metadata, rather than relying on
the narrower disk-capacity projection. Two fresh IAM evaluations must grant
`compute.instances.osAdminLogin`, `compute.instances.getSerialPortOutput` and
`iam.serviceAccounts.actAs` on the exact original resources. Unknown, denied,
changed or mismatched decisions are refused. Authenticated project checks bracket
the reads; source changes, expiry, cancellation and backward clock movement
invalidate the receipt. This read-only evidence does not issue a credential;
the signing stage consumes it under continuous ownership.

The internal disk-growth credential stage reserves a create-only journal,
refreshes cloud and login admission, reads the current OS Login profile and
original VM host key, and durably records dispatch before signing once. It saves
a result hash before interpreting the certificate, including on transport
failure. Ambiguous outcomes, cancellation, expired admission, lost ownership
and changed journal files refuse a usable credential and prevent redispatch.
Private keys and certificate bytes remain in memory. The execution gate now
requires the resulting process-local credential and checks its journal custody
before and after admission. Saved receipt JSON cannot recreate that capability.
These tests establish local safety behavior, not live-provider growth acceptance.

The resize journal now confirms only the original submission retained after its
successful dispatch. Under continuous approved ownership it waits for that exact
provider operation and verifies the original VM, boot disk, disk type and exact
new data capacity. Confirmation has its own create-only intent, outcome and
verified records. A later capacity failure preserves available operation evidence
without producing a confirmation capability. Repeated confirmation attempts and
imported JSON cannot authorize the filesystem stage. Cloud resize confirmation
is separate from filesystem completion and from live end-to-end acceptance.

The internal filesystem stage now consumes the same execution gate and
process-local resize confirmation used by the original dispatch. The approved
recovery/cost admission, credential and resize evidence must still be valid.
It refreshes login permission, profile, the original host key and exact new cloud
capacity before opening pinned SSH, then records dispatch before one guest grow
attempt. A separate fresh pinned connection verifies the grown receipt and
geometry after repeating the provider checks. Intent, admission, dispatch,
receipt, outcome, readback and verified records retain partial progress; lost
responses and failed verification cannot silently repeat growth. Continuous
ownership spans both connections. This stage does not release ownership or
claim that the complete CLI workflow or live-provider acceptance is finished.

The disk-growth controller now connects credential issuance, fresh execution
admission, a single cloud resize, original-operation confirmation and separately
verified filesystem growth under the same owner. Its terminal intent hashes the
verified outcome, including the original disk ID, old/new capacity, resize and
filesystem record hashes, and guest receipt. Closure rechecks retained records,
expiry and ownership before release. Only a recorded successful release produces
a successful result; errors preserve evidence and stop renewal without trying
to repeat growth. The controller supports only the first growth from the original
apply and one short-lived credential window. `provision grow-execute` exposes
this controller only in live-enabled builds; live-provider acceptance remains
pending.

Provisioning records independent recovery-escrow version metadata in
`deployment-host-session-<operation>.escrow-versions.json` before authorizing
the PBM configuration write. `DeploymentHostEscrowReadbackV1` binds the
authenticated host receipt digest, the original secret-parent metadata and
recorded policy digests, and the `EscrowVersionMetadataV1`
observation. Version names, provider creation times and etags must match the
host receipt. The boot grant's protection digest includes this readback
record's digest. Its private file identity, permissions and contents remain
checked throughout the session. The record contains no secret values; value
hashes are host claims and do not establish recovery acceptance. Existing
session-outcome records retain their `DeploymentHostSessionOutcomeV1` format.

## Host boot and maintenance fences

The activated host keeps two create-only, root-owned journal directories under
its signed stack. `boot-runs/<kernel-boot-id>/` records the original grant and
engine digest, both native unit references, each start intent and result, a
MongoDB/PBM health observation, and completion. The boot guard refuses a second
attempt in the same kernel boot and refuses a later boot if any earlier run is
missing a step, has extra or changed files, or lacks verified completion.
Inspection of these records does not authorize replay or cleanup.

`maintenance/operation.intent.json` is written before a running VM can begin
a reviewed stop or restart. It binds the original activated stack, fresh held
cloud ownership and the completed automation record set. The host boot guard
and scheduled automation refuse any record in that directory, including
unknown or partial entries. A crash leaves the fence for manual recovery;
deleting or editing records is not a resume procedure. The controller-facing
maintenance command and completion procedure are still under development.
The reviewed `serviceEvidenceSha256` is the exact completed-automation ledger
digest reported by the read-only quiescence inspection. The host observes that
ledger again under its maintenance gate and held cloud owner, then refuses an
intent if its digest differs from the review. The original MongoDB and PBM
creation/start receipts are independently checked and retained as service
identity evidence; the ledger digest does not replace those checks.
For an original-VM review, the controller can obtain that ledger digest through
an existing pinned SSH inspection after fresh project identity, OS Login profile
and original numeric host-key checks. The command requires the original control
bucket and attached-VM identity preflight before the guest inspection runs.
This read-only preview requires an already issued short-lived credential and
grants no cloud ownership. Execution must repeat the host inspection under its
approved, continuously held cloud lock.
For an original stop/restart review, `resourceObservationSha256` identifies a
canonical, short-lived snapshot of the original numeric VM and attached disk
observations, the currently accessible rehearsed recovery route and protection,
and the authenticated host inspection. The review also pins the ledger digest
in `serviceEvidenceSha256`. A controller must match both fields to fresh
observations before asking for consent. These snapshot bytes include observation
times and are not reusable as a later provider read: execution must observe the
same original identities and current protection again under ownership.
To break the dependency between the review digest and observations, the
controller uses an internal read-only draft with zero placeholders for those
two evidence hashes. Its action, original identities, recovery, modeled cost
and expiry are already fixed. A final review may replace only those two fields;
the controller approval parser and host request parser both reject either zero
placeholder, so the draft cannot be approved or executed.
The read-only original-VM preview now prices the operator's explicit monthly
workload, fixes that draft, observes the rehearsed recovery route and original
numeric VM/disks, and inspects the authenticated host ledger last. It emits a
canonical final review plus a separately expiring evidence receipt only if all
three observations are still fresh and match the unchanged draft. The caller
must provide a valid short-lived original-host SSH credential. This API does
not persist an approval, acquire the cloud lock, create a host fence or signal
a service.
The preview can prepare a `DeploymentApprovalV1` only after the operator has
explicitly accepted the exact final review digest and scope. That binding checks
the unchanged canonical review, both forecast receipts, the resource snapshot
digest, and the short preview-evidence expiry at the consent time. The caller
supplies the consent event; this helper does not establish who approved it or
hold the cloud lock. A later execution must independently reprice and reobserve
the original resources under its continuously held owner.
The original-VM cost preview prices the eleven existing monthly workload groups
from fresh scoped catalogs and observed storage, secret and NAT floors. Its
running figure is that **modeled** workload baseline. Its retained figure
subtracts only the original VM's priced CPU and memory; all other modeled
charges remain. Both receipts explicitly say `completeWorkloadCoverage:false`:
they are scenario estimates, not a promise that every future byte or request is
known. The one-GiB increment required by the shared pricing reader is excluded
from both figures and never proposes a disk change. Before execution, pricing,
workload assumptions, approval and the separate budget guard must be rechecked.
The read-only approved-cost comparison extracts the explicit workload from the
two saved forecast receipts, verifies their hashes against the approved review,
and obtains a current quote for those same assumptions. It rejects a higher
retained monthly estimate for either action; a restart also rejects a higher
running estimate. A stop may still reduce an already increased running bill.
The comparison receipt states that workload coverage is incomplete and grants
no ownership, service signal or VM mutation.
The read-only original-VM admission combines that approved-cost comparison
with fresh protection of the rehearsed recovery route, the original protected
RUNNING VM and both attached disks, and an authenticated host ledger read. The
host must still report the exact scheduled-backup digest in the approved review.
Its receipt records a new resource-observation hash, distinct from the
consent-time hash because timestamps change, and expires at the earliest input
deadline. It cannot be replayed as a cloud lock, host fence or effect permit;
execution must repeat the relevant observations under continuous ownership.
An active host session may append `maintenance/refresh-000001.json` and higher
sequential records only while its old request is live and a newer request for
the same review and acquisition has been independently checked against the
current cloud lock. Each record links the previous and new request hashes,
lock hashes and generations. The original intent records both the signed
request’s `requestLockGeneration` and the independently observed
`lockGeneration`; a heartbeat between signing and fence creation can advance
the latter. Refresh continuity starts from the signed request generation.
A refresh must extend the current expiry; signing a reused owner observation
again does not grant an extension.
Missing, altered or extra refresh files invalidate the session; these records
never extend an expired review or authorize recovery.
The internal PITR-pause step writes `maintenance/pitr-pause.intent.json` before
its one conditional PBM configuration update and
`maintenance/pitr-pause.outcome.json` only after the exact paused configuration
is acknowledged and read back. Both files bind the original operation and
configuration and remain part of the maintenance fence. An absent or ambiguous
outcome blocks retry; the pause alone does not prove a drained PITR worker or
stored recovery bytes and never permits a service or VM stop.
After the exact pause outcome, the internal read-only drain step may append
`maintenance/pitr-drain.observed.json`, binding the newest validated
scheduled-backup completion record, the paused configuration, empty PBM operation
locks, and a contiguous PITR index. A
missing, changed or foreign drain record keeps the original fence. This record
does not certify the indexed object bytes or grant shutdown authority.
`maintenance/pitr-bridge.observed.json` may follow with a fresh bridge chunk and
index window matched to that same backup and unchanged drained index. It binds
the input hash for an independent cloud-object byte read. The bridge record is
metadata only; it cannot substitute for the resulting byte-verification receipt.
The internal maintenance preparation protocol uses a fresh random host challenge
and separately signed commands. Each command binds the operation, current approved
request, challenge, sequence, previous result digest, exact payload and expiry.
Admission envelopes cannot themselves begin maintenance. Fixed preparation stages
are begin, PITR pause, drain, bridge, PITR byte receipt, full route byte receipt,
a fresh provider boundary, service shutdown, and engine shutdown.
A signed refresh must retain the same unbroken acquisition and approval; subsequent
commands must use its new request digest. Replays, changed keys, reordered stages,
expiry or ambiguous host results permanently revoke that in-memory session while
preserving its fence. The internal `stop-services` command follows the provider
boundary; the agent exposes it through the fixed signed
`run-maintenance-session` stream. The GCP restart coordinator drives this stream
under continuous ownership monitoring.
`maintenance/pitr-bytes.verified.json` may follow only when the controller sends
one fresh independently downloaded object-generation receipt for that exact
bridge input. The host matches the enrolled PBM bucket and prefix, object name,
input hash and size, validates the receipt's generation, checksum fields and
short evidence window, then pins the
receipt to the original bridge record and maintenance request. Authentication of
the controller transport is a separate prerequisite. This single chunk does not
prove the complete PITR window, base archive, DR copy or restore, and the record
does not yet permit a service or VM stop.
`maintenance/recovery-route-bytes.verified.json` can then pin the controller’s
complete selected home/DR byte comparison. Its canonical shared receipt binds
the reviewed history, bridge input, preceding PITR receipt, selected generations
and verified byte digests. The host checks the paused native boundary again,
requires at least the base archive, oplog, metadata and all indexed chunks, and
bounds expiry by both the PITR receipt and reviewed authorization. The journal
pins the file identity and exact bytes; missing, replaced or foreign records
retain the maintenance fence. This internal stage still requires authenticated
controller transport and fresh protection of the reviewed restore proof before
any service-stop authority.
`maintenance/provider-boundary.verified.json` follows the complete byte receipt.
The controller independently repeats approved cost, protection and availability
of the reviewed isolated rehearsal’s recovery route, and original protected VM
and disk checks. This provider-only check does not try to reacquire the host
automation gate. Its separately signed command binds the provider result to the
retained session; the host rechecks paused PITR and pins the result to the exact
route-byte journal. The effective window ends at the earliest provider, byte
receipt or approval expiry. This remains evidence for a later stop decision,
not authority to signal a service.
Immediately before each service-stop decision, the host must re-read the
paused configuration, empty PBM operation locks, index and bridge under its
retained session. A second drain observation brackets the bridge read. The
read-only continuity check requires the same indexed chunks and bridge identity
and size, a still-fresh byte receipt, and live ownership on both sides of the
native reads. This internal prerequisite is not a shutdown command or a
substitute for complete recovery verification.
Before a running maintenance intent, the host also reads and retains the
original MongoDB and PBM container creation/start records. Their full container
IDs, common daemon identity and fixed recipes must match the signed enrollment;
later host checks pin those four files by inode and exact bytes. Historical
container records are inputs to fresh engine inspection, not authority to stop
or resume a process.

The separately signed `stop-services` command consumes one shutdown attempt.
It pins both running container incarnations before sending PBM's fixed SIGINT,
then MongoDB's fixed SIGTERM. Each service has three create-only records under
`maintenance/`: `service-pbm-stop.intent.json`,
`service-pbm-stop.signal.json`, `service-pbm-stop.stopped.json`, and the
corresponding `service-mongo-stop.*.json` files. Each record binds its preceding
record, original container creation, live process and daemon identities, and
short authorization deadline. MongoDB's intent additionally binds PBM's clean
exit record. The signal acknowledgement alone never proves a clean exit.

Fresh read-only checks require PBM to remain stopped before and while MongoDB
stops, and both exact clean exits must still hold before returning success.
These checks retain each original creation, start and finish timestamp and fixed
recipe; a failed check permanently invalidates the in-memory proof. Missing,
replaced, extra or contradictory journal files, ownership loss, cancellation,
expiry or ambiguous outcomes preserve the fence and prevent further effects.
There is no force-kill fallback or automatic retry. This internal stage does not
stop Docker or the VM, restart services, release the maintenance fence, or expose
a public VM-operation command.

The next separately signed command, `stop-engine`, requires both retained service
exit capabilities and the same fresh recovery window. It records
`maintenance/engine-stop.intent.json`, binding the original service exit records,
provider boundary, exact engine files, systemd manager and reverse unit order.
For each unit it writes `engine-dockerd-stop.intent.json`,
`engine-dockerd-stop.queued.json`, `engine-dockerd-stop.completed.json`, then the
corresponding `engine-containerd-stop.*.json` records. Unit intents bind the
original PID and systemd invocation; the dockerd PID must also match the daemon
that acknowledged the service signals. Job outcomes bind the exact returned job
path and ID. A queued job never permits advancement, and containerd cannot stop
without a verified successful dockerd completion.

Before dockerd shutdown, fresh checks require both services to remain stopped.
After the first queued native stop, the pinned Docker connections close; native
systemd checks, retained host custody, ownership and the durable journal govern
remaining steps. Failed and unverified outcomes remain auditable but cannot
admit another effect. Missing replies, expiry or partial completion preserve the
maintenance fence. No retry, repair, unit disablement, VM operation or fence
release is implied. This engine stage is internal to the signed agent stream;
no public VM-operation CLI is enabled.

The signed `finish` command now writes `maintenance/stop.completed.json` only
after both engine units have verified successful stop outcomes. This create-only
seal binds the stopped kernel boot ID, original boot authorization, engine
recipe, exact canonical maintenance request, and hashes of every prerequisite,
refresh, service-stop and engine-stop record. The host checks native custody,
live ownership and the complete journal around the write. Missing, changed or
partial evidence refuses the seal; an uncertain write is never retried.

The stop seal remains part of the maintenance fence. It does not authorize
startup or prove database recovery. Post-boot resume must authenticate fresh
authority, verify the original resources and a different kernel boot, and
complete the recovery protocol before automation can resume.

The private host resume implementation records a separate create-only
`maintenance-resume/` directory. Its ordered stages are `intent`,
`engine-completed`, `mongo-intent`, `mongo-acknowledged`, `mongo-started`,
`pbm-intent`, `pbm-acknowledged`, `pbm-started`, `health`, `pitr-intent`,
`pitr-completed`, `recovered-health`, `completion-health`, and `complete`.
Each filename begins with its two-digit zero-based stage index. Up to 64
`request-refresh.NNN.json` records preserve continuous signed-request renewal;
each names the preceding stage and request. Neither renewal nor later health
observations change earlier records or extend the original start authority.

Before PITR is enabled again, the controller must independently verify the
original recovery bytes and current provider protection. The recovered-health
record then identifies contiguous coverage through the new PITR epoch and a
fresh observation of the original bridge. Final controller proofs cover the
home and DR bytes for that window. A separate completion-health probe observes
the database, original processes, TLS and unchanged PITR configuration after
those proofs, preserving at least the verified coverage. Only then can the
new boot journal complete. The terminal resume record binds every preceding
stage and refresh, the original stop seal, and the exact completed boot journal.

Ordinary automation recognizes this completed fence only when its caller
supplies an independently verified boot-authorization digest. The reader reloads
the matching signed enrollment, original services and backup target, and checks
the semantics of the complete stop/resume history and boot records. Hashes or
stage filenames alone are insufficient. Missing, foreign, partial, changed or
unrecognized records remain fenced, including an orphaned resume directory
whose original stop journal disappeared. Recognition is historical; the actor
still requires its own current native admission, boot authorization, automation
gate and released cloud ownership. No journal is deleted.

These host components are locally tested but not yet live-verified on Linux.
The host now accepts a separate signed post-boot stream through the fixed
`run-maintenance-resume-session` agent command, using the same root Linux AMD64,
release trust and original enrolled stack checks as preparation. Recovery has
distinct challenge, command, envelope and result schemas and its own signing
domain; preparation commands cannot be replayed into recovery.
The ordered commands are `resume-begin`, `resume-engine`, `resume-services`,
`resume-health`, `resume-pitr`, `resume-recovered-health`,
`resume-completion-health`, `resume-complete-boot`, `resume-complete`, and
`finish`. A pending recovered-health receipt stays at that stage, with at most
64 probes. Refreshes remain bound to the same live acquisition and are refused
after completion health. The terminal `finish` acknowledges the preceding
completion result without repeating the seal write; disconnect still cancels
the active step before closing retained custody. Admission alone creates no
recovery intent or native mutation authority.

Controller SSH recovery orchestration is implemented and covered by SDK
integration tests. The public lifecycle CLI and live Linux acceptance remain
unfinished. The current stack journal supports one maintenance
operation; a second operation is refused because completed-journal rollover
has not been implemented.

The internal maintenance stream uses a four-byte big-endian length prefix around
canonical signed envelopes and results. Admission and command messages have
separate size limits checked before allocation. One reader watches for EOF,
invalid frames, request expiry and extra commands while a host stage executes;
these conditions cancel the stage and preserve its durable outcomes before
closing custody. Only a valid signed refresh extends the current request window,
and the original review expiry still caps the stream.

After the final engine-stop result, a signed `finish` command must bind that
result's digest. It acknowledges receipt and closes the stream without a trailing
response. EOF alone is never successful completion. Finishing closes retained
host handles while leaving the maintenance fence and cloud ownership untouched;
it is not a VM-operation result or a fence-release permit. The fixed agent
command `run-maintenance-session` requires root Linux AMD64,
stamped release trust, an original root-owned stack and the enrolled controller
key pin. The Go restart API supplies the controller orchestration; a CLI is
not yet exposed.

The maintenance SSH transport opens only the fixed agent stream, behind the
original-VM control-read check. It snapshots the enrolled controller key,
signed request and control target, and binds them to the original boot grant,
release and numeric VM/disk identities. The host challenge must match that
request and its exact expiry. Each exchange verifies the command signature,
sequence, preceding result digest, response schema, request digest and timestamps.
A required stage-specific receipt validator must accept the detached receipt
before the transport advances; SSH authenticity alone is not recovery proof.

An idle request expires even while the SSH connection remains open. A signed
same-acquisition refresh replaces its request deadline; receipt rejection,
cancellation, lost replies or malformed responses permanently close the session.
`finish` additionally requires EOF with no trailing bytes and a successful SSH
exit. Copies share the same revoked state. This transport neither signs commands
nor acquires an owner, records controller effect intents, reconnects or retries.
The private GCP controller boundary now keeps the SSH session inside the approved
ownership monitor. Before opening it, the controller repeats admission, signs a
fresh request and writes a create-only session intent. It independently refreshes
the project number, OS Login profile and original numeric VM host-key pin, and
rechecks project identity after the SSH challenge. The short admission timer is
separate from the retained session lifetime.

Controller records use `deployment-vm-maintenance-<operation>-host.*.json`.
The intent contains the approved review, signed request and admission receipt;
the challenge starts its command chain. Each numbered command has a signed
intent persisted before transmission, a receipt persisted before semantic
validation, and an outcome. Missing, changed, replaced or unexpected journal
files refuse further commands. Failed or uncertain stages close the connection,
preserve records and cannot reopen the same operation. A final session record
binds the signed finish outcome and fresh owner evidence. It proves neither VM
shutdown nor permission to clear the host fence or release ownership.

The controller's concrete begin validator binds the fence to the signed request,
original boot authorization and reviewed automation history. The host-observed
lock generation may reflect a legitimate renewal; the separate signed-request
generation must match exactly. Its refresh validator checks both request hashes,
both lock hashes and generations, approval and acquisition, and the host record's
time. It authenticates and checks continuity before sending a refresh and advances
the retained parsed request only after accepting the persisted receipt.

The concrete PITR-pause command validates that the authenticated acknowledgement
reports disabled PITR for the original storage configuration and manifest. It
checks the configuration/document identifiers, epoch ordering and observation
time, then retains that exact state for the later drain check. A rejected receipt
is preserved and terminates the session before another command; a successful
pause alone proves neither draining nor protected recovery bytes.

The concrete drain command requires that retained pause acknowledgement and
checks the returned configuration, epoch, replica set, backup metadata shape,
index bounds and observation ordering before retaining the authenticated index.
A mismatch preserves the receipt, fails the session and prevents later commands.
This receipt contains a fresh backup snapshot, not the original completion
observation. The concrete bridge command binds the host-supplied original
completion observation to that retained snapshot, requires an unchanged index
and a matching first oplog chunk, and rejects stale or reordered observations.
It retains the authenticated verification input for subsequent independent
object-byte checks; accepting the metadata does not authorize a stop.

The restart coordinator validates the remaining preparation and recovery
receipts, independently downloads generation-pinned recovery bytes from home
and DR storage, refreshes signed requests when needed, and performs one STOP
and one START with durable request, response and readback records. Ambiguous
STOP prevents START. Post-start completion requires fresh PITR coverage and
independent byte verification after PITR resumes. Provider RUNNING alone is
insufficient.

`RestartOwnedOriginalVM` returns the exact
`deployment-vm-maintenance-<operation>-host.restart-completed.json` bytes and
retains the caller's ownership. Its separate resume journal uses
`deployment-vm-maintenance-<operation>-host-resume.*.json`.
`RestartOriginalVM` wraps the same coordinator with original-storage ownership
acquisition and verified release. Both APIs require previously issued host
credentials; neither implicitly issues credentials.

Release requires a private completion capability constructed by the running
coordinator. It rechecks both controller journals and the original history before
and after observing ownership. A saved completion or terminal-intent file cannot
reconstruct that authority. The storage release gate checks it again around
fresh provider reads and bounds the write by both the recovery-proof deadline
and the final health observation's 30-second freshness limit.

The lifecycle writes
`deployment-operation-<operation>.deployment-terminal-intent.json` before
release, binding the exact restart result. Verified release is followed by
`deployment-terminal-result.json` with schema
`OriginalVMRestartLifecycleCompletedV1`, the released provider descriptor and
hash, and the restart evidence. The API's `Released` flag becomes true only
after that record is durable. The result embedded in the terminal record is the
pre-release result bound by the intent; its `released` flag remains false.
An uncertain release writes `deployment-terminal-uncertain.json` and returns an
error with `Released` false, even when restart completion evidence is available.
Failures stop local ownership maintenance, preserve the remote lock state and
all journals, and do not authorize a retry.

SDK tests cover successful release, corrupt recovered DR bytes, changed resume
journals, and uncertain release responses. These fixtures do not establish
native-host or live-cloud acceptance. Credential issuance, the public
VM-operation CLI, and live acceptance remain unfinished.
