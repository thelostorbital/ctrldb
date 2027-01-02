# Application access

`provision apply` gives each declared application private, scoped database
access during the same operation that creates the deployment. Access is part of
phase 1; a manifest without a valid `vpc-app` profile produces a plan blocker.

## What the manifest declares

Each `spec.access.profiles[]` entry must have:

- `kind: vpc-app`;
- `role: read` or `readWrite`;
- one or more `databases`, excluding `admin`, `config` and `local`;
- one or more `sources` of kind `service-account` in the same project.

CIDR sources, cluster roles and system databases are refused rather than
narrowed. `spec.access.firewallLogging.application` must be `true`.

## What apply creates

After the escrow secrets, the same environment lock continues with, in order:

1. `ctrldb-<env>-mongodb-ca`, which holds the private CA certificate. Every
    declared application identity can read it.
2. One `ctrldb-<env>-app-<profile>` secret per profile, which holds the
    connection URI. Only that profile's service accounts can read it.

Each secret uses the escrow residency regions. Its complete direct policy grants
the host identity the add-only escrow writer role
(`secretmanager.versions.add`) and grants the consumers
`roles/secretmanager.secretAccessor`. Nothing else is granted, and the
workstation account never reads a payload.

After the DR copy job is created and read back, apply creates the application firewall
`<instance>-app`. It allows only the declared service accounts to reach the
database host's service account on TCP 27017, with logging enabled. Before
dispatch, the rule's sources must equal the CA secret's readers and its target
must be the original host identity on the original network. The rule must be
absent. Apply then inserts it once, waits for that operation, and reads it back
twice. A source range, tag, deny entry, other port or disabled logging fails
the stage. Closure requires this stage.

## What the host does

After PBM storage is configured and before the first backup, the controller
issues a signed, short-lived access permit. Before issuing it, the controller
re-reads every access secret: the original creation metadata, the exact
recorded policy, and no existing versions. On the host, for each profile:

1. Generate a 256-bit password.
2. Add one secret version containing
    `mongodb://<profile>-a:<password>@<private-ip>:27017/<first-db>?tls=true&authSource=admin&authMechanism=SCRAM-SHA-256&replicaSet=<rs>`.
    The password exists only in that version.
3. Create the user `<profile>-a` as `rootAdmin`, with the role on exactly the
    listed databases. An existing user of that name is never modified.
4. Connect as the new user to the private address, verifying the server
    certificate for that IP. A `readWrite` user writes, reads back and removes a
    probe document; a `read` user lists it. The host then requires a wrong
    password to fail with `AuthenticationFailed` and a read of
    `admin.system.users` to be refused.

5. Create `<profile>-b` with no roles and a separate random password that is
    never published. An existing standby is refused. Read back its original
    UUID, ownership and empty authorization. The signed access configuration
    names both slots explicitly.

The receipt contains both user identities, version names, payload digests and
the proof results,
never a password or URI. The controller validates it, then re-reads every
secret and requires exactly the one reported enabled version before it signs
activation.

## Connecting an application

Give the application VM the declared service account. At startup, read the URI
secret and the CA secret, write the CA to a private file, and connect with
`tlsCAFile` pointing to it. Hostname verification must stay enabled; the server
certificate covers the private IP. Never use `tlsAllowInvalidCertificates` or
`directConnection`.

## Not covered yet

- Credential rotation: password replacement, secret publication, application
  handover and retirement of the old slot.
- Revocation and later profile changes. These need a post-activation operation.
- An end-to-end connection from a real application VM, which is part of
  disposable live acceptance.

Provisioning records each created user's MongoDB UUID, ownership operation,
canonical authorization digest and observation time in `HostAccessWriteV3`.
The controller checks these against the original provisioning operation and
permit window before accepting the private access proof. Failed creation
returns no identity evidence. These records supply the original user reference
needed by later rotation; they do not implement credential rotation. Older
`HostAccessWriteV1` and `HostAccessWriteV2` receipts lack the complete pair and
are not accepted by the
current provisioning validator. Use matching controller and host artifacts.

The standby is `authorizationLocked`: it has no granted roles. This does not
claim that its password cannot authenticate. Rotation must replace that
undistributed password and verify the new credential before publishing it.

## Inspecting original users

The installed agent's read-only `inspect-application-users` command requires
`--stack`, the independently pinned `--session-key-sha256`, and
`--access-receipt-sha256` from the controller's original successful access
receipt. It checks the signed historical permit, original enrollment and live
host resources, then reads each user's UUID, ownership, authorization and
active/idle connection counts. The original files and live host are checked
again before a bounded `HostApplicationUsersV1` report is returned.

A missing or replaced user, changed roles outside the declared scope, partial
connection results, source-file replacement or stale evidence fails the whole
inspection. Both users being active is reported as observed; it does not prove
that consumers have switched. This report neither authorizes rotation nor
substitutes for fresh protection, ownership, approval and handover checks.

## Rotation request binding

The internal application-rotation request format binds one profile, its active
and standby slots, the original successful access receipt, enrolled host and
reviewed user observations to a separate approval and exclusive deployment-lock
acquisition. Requests expire within two minutes and cannot extend the reviewed
30-minute window. The original enrolled controller signs a domain-separated
envelope; a key supplied by the request is never accepted.

The controller's preparation approval binds the exact canonical review, account,
environment, operation and fixed preparation steps to that ownership acquisition.
It does not authorize publication, consumer handover or retirement. Requests are
issued only under the matching live owner; external signing is checked again
for cancellation, clock rollback, approval expiry and owner loss before a signed
request can reach the host exchange. The host must still authenticate original
history and independently establish all mutation prerequisites.

The read-only admission check verifies original activation, both original user
UUIDs, the declared secret target and the current provider lock lineage. Changed
source files, ownership or unbound reviewed user evidence fail closed. A standby
with reported connections is refused.
This protocol is not a public rotation command: native host custody, fresh
protection, current secret metadata, administrative exclusion and durable intent
are still required before any password change. Publication, consumer handover
and retirement remain separate required stages.

The controller's read-only application-secret observer checks the pinned
original secret identity, exact direct readers and add-only writer role, every
version's metadata, and the explicit `latest` metadata. It forces fresh reads
through both passes and refuses drift, unexpected enabled versions or a latest
version outside the pinned receipts. One enabled version is normal; two are
accepted only when both are explicitly supplied for a handover. No credential
payload is read.

A stable state digest can bind a fresh observation to the rotation review; this
does not authenticate the supplied creation/version receipts or prove inherited
IAM, effective access, payload contents or publication authority. Those remain
separate controller gates. `latest` means the most recently created version,
not the newest enabled version, as specified by the
[Secret Manager API](https://docs.cloud.google.com/secret-manager/docs/reference/rpc/google.cloud.secretmanager.v1).

The controller can now derive the original secret/version pins through
`ReadApplicationHistory`: it checks the completed apply and its session digest,
original VM/disks, enrollment and signed activation, signed access permit,
successful access receipt and secret creation journals. The access receipt must
match both the completed session and the protection result, including the
original UUID pair, private address and activation CA digest. This relies on
custody of the local state directory: the permit signature authenticates its
authorization, while receipt UUIDs and provider acknowledgements rely on the
completed journal and local custody. Fresh host inspection must independently
match those originals.

`ObserveOriginalApplicationSecretState` uses that checked history and checks
its files again after the fresh metadata reads. A missing or changed journal,
unknown profile, or enabled/latest version different from the original receipt
fails the observation. Later rotations require their own authenticated history;
they cannot be inferred from the current secret inventory. This connects
original provisioning custody to metadata inspection, while fresh host and
protection checks, effective IAM and mutation authority remain required.

The controller's `ObserveOriginalApplicationUsers` path now runs that installed
inspection over pinned IAP/SSH using already approved, journaled access. Fresh
project identity, OS Login profile and the original numeric VM's host key are
checked before dispatch; project identity and local custody are checked again
afterward. The fixed command receives no stdin or credential payload.

The complete response must match the original receipt, enrollment-bound boot
configuration, both UUIDs per profile, ownership and connection-sample ordering.
The result expires no later than its host report, login profile, host-key proof
or SSH access. Unknown/duplicate response fields, partial results, failed SSH
exit, stale samples and replaced history are refused. This remains an inspection
path; obtaining access, approving rotation and establishing fresh mutation
protection are separate requirements.

The internal `RetainEnrolledApplicationRotation` session verifies the signed
request before retaining the original runtime and mounted-volume handles and
the shared host automation gate. Revalidation brackets fresh cloud ownership
with the original enrollment, activation, current boot and access-receipt
checks. A new signed request may extend an unexpired session only for the same
review, approval and acquisition; a changed generation without a legitimate
renewal, observation rollback, expired proof, cancellation or lost local custody
permanently refuses that handle. Closing releases the local handles and gate,
not the controller's cloud lock.

This session grants no database mutation capability and writes no journal.
Fresh recovery evidence, effective IAM and secret metadata, administrative
exclusion, durable mutation intent and the remaining rotation lifecycle still
have to be connected before a password-changing command can use it.

The retained session's `ObserveRecovery` now reads the latest completed
scheduled backup from its owned automation history, requiring every scheduled
attempt to be resolved. It brackets fresh primary/PBM health and the contiguous
PITR index/bridge with unchanged PBM configuration, local history and current
host/cloud custody. Missing chunks, configuration drift or PITR lag beyond the
configured slice span plus five minutes refuse the session. No PITR worker is
paused and no backup is dispatched by this check.

The result names the exact bridge for independent object-byte verification.
Its expiry preserves the earliest sample's age. These are native metadata
observations, not proof of stored bytes or a restore, and they do not replace
the enabled-secret-version snapshot, effective access checks or mutation intent.

The same bracketed native index observation now retains the exact chunk that
reaches the current window end, including its metadata identity and digest.
This can differ from the first post-backup bridge. The controller can stream
that selected object's pinned generation under an explicit byte cap and check
its size, CRC32C and SHA256, with fresh bucket/object metadata checks before and
after the download. Replacement, corruption, expiry and clock rollback refuse
the receipt. Downloads do not persist payloads to disk.

That receipt binds one object's bytes to the supplied window observation. It
does not authenticate the host report, verify all chunks, decompress or restore
the data, or authorize rotation. The retained controller collector described
below connects it to authenticated host custody; mutation prerequisites remain
separate.

`ObserveOriginalApplicationSecretAccess` now derives the enabled-version pins
from the checked original apply history and evaluates effective permissions for
the configured host writer and the selected profile's application readers.
The host must be able to add versions but lack allow grants for reading existing
payloads or modifying/deleting the secret or its enabled versions. The profile's
readers must be able to read those exact versions and lack the write/lifecycle
grants. Unknown IAM decisions refuse the observation.

Two complete permission evaluations run between fresh secret metadata, direct
policy, writer-role and version-inventory reads. Each evaluation reads the secret,
project and every ancestor allow policy, plus complete definitions of roles that
could apply to the named principals. Conditions and unresolved group, domain or
principal-set membership remain possible grants. A negative check can use these
policies only when no possible binding grants that permission; otherwise it uses
Policy Troubleshooter. Required positive access always uses Troubleshooter,
including its allow, deny and principal access boundary decisions.

The `ApplicationSecretAccessV2` receipt distinguishes policy-based no-grant proofs
from Troubleshooter results and retains the complete allow-policy snapshot. It
does not invent deny or boundary results for a policy-based proof. Both snapshots
must agree, including full role definitions, and ancestry is checked around the
reads. Every read uses the official Go clients afresh, and at most three role
reads run concurrently. Changed state,
unknown required decisions, expired evidence or replaced local history fails the
result; later reads do not renew its original expiry of at most one minute, or
five minutes for the read-only rotation review.
This checks the named principals only. It does not exclude all other principals,
verify service-account incarnations, exercise live token access, or grant
rotation authority. The retained controller collector consumes this evidence;
the durable rotation lifecycle remains unfinished.

The retained host session can now accept a separately signed controller
attestation through `AcceptControllerEvidence`. The enrolled controller key and
a distinct signature domain bind it to the exact current request and retained
recovery report. The host checks the PITR receipt's configured bucket and full
object path, the original enabled secret-version receipt, the reviewed secret
state digest and every expiry bound. Secret observations must belong to the
current signed request and may overlap the native recovery reads. Byte
verification must follow the exact retained recovery challenge; acceptance
does not extend its lifetime.

Request renewal clears the old challenge and attestation. New recovery reads,
closure or refusal also invalidate prior evidence. Acceptance retains only
read evidence and writes no journal or database state. Independent
principal/administrative exclusion, durable mutation intent and the rotation
lifecycle remain required before changing a password.

The agent's `run-application-rotation-session` entry point now serves a bounded,
read-only signed stream. A random host challenge, monotonically increasing
sequence and preceding-result digest bind each command to this connection and
current request. Only the original enrolled controller key can sign `begin`,
`revalidate`, `recovery`, `publication`, `refresh`, `controller-evidence` and
`finish`. Unknown commands, replay, pipelining, changed enrollment, expiry and
disconnect terminate the session and release its native custody. Command deadlines
bound individual
reads while the stream context retains custody across commands.

A refresh requires the same unexpired approval and acquisition and clears prior
recovery/evidence. Evidence submission requires a new recovery observation after
refresh. Signed finish closes custody; it does not report a completed rotation.
The controller SSH client and evidence issuer connect this stream to
original-history and provider checks as described below. No password or secret
mutation is available through this protocol, and successful Linux native
admission has not yet been live verified.

The controller's `hosttransport.OpenApplicationRotation` now connects to that
fixed agent command through the pinned SSH transport and original-VM permission
check. Before dispatch it checks the original boot grant, release, control
identity, complete user receipts, selected profile and idle standby against the
signed review. Caller-owned receipt and key buffers are copied before I/O.

Every command and response must match the current request, host nonce, sequence
and prior response digest. Callers must independently validate each returned
receipt; transport authentication alone grants no provider or recovery authority.
Renewal retains the same approval/acquisition and requires fresh recovery before
evidence submission. Cancellation, refusal or expiry closes all copies of the
session; it never retries or reconnects. Signed finish requires EOF and a
successful SSH exit. These transport checks do not establish mutation authority
or prove live rotation acceptance.

`ReadClient.OpenOriginalApplicationRotation` now opens the retained exchange
only after checking the original completed apply/enrollment hashes and account,
fresh project identity, OS Login username, and the original numeric VM's pinned
host key. Each command stays within the earliest current provider/access expiry
and is bracketed by fresh project identity and unchanged local history. Receipt
validation and the final provider read remain inside the signed command's deadline.
Changed history, clock rollback, cancellation or expiry closes every copy.

`RefreshHostEvidence` can replace still-current OS Login and host-key observations
with fresh provider reads. It requires the same project number, exact profile
identity and digest, numeric VM target and host-key bytes. All reads must finish
before the old observations expire. The expiry timer is replaced only after those
checks succeed; expired or canceled custody cannot be revived. The returned
credential-free observation records identity hashes and the previous/new bounds.
It sends no host command and changes no protocol stage. Neither this refresh nor
request renewal extends the original certificate/access or review deadline. A
request renewal alone cannot refresh provider observations. No credential or
grant is issued by this wrapper.

`CollectOriginalApplicationRotationEvidence` uses the recovery report retained
from that authenticated exchange, the current signed request, and a fresh
original-secret access observation. It derives the original protected home
bucket from the completed apply records and checks the selected chunk's bytes
with fresh project-identity checks before and after. Additional backup records
are checked through a detached history index and rechecked after the provider
read; the shared application history is not changed.

Secret access checks accept preparation and full-lifecycle reviews; V2 matching
requires its complete validated lifecycle policy as well as the exact original
secret bindings. Checks may precede recovery, but must belong to the current
request. Byte verification must follow recovery. The unsigned result expires at
the earliest request, recovery, secret, byte-proof or provider/access deadline.
Refreshing the request discards prior recovery and collected evidence. A new
recovery report replaces them; failure or closure invalidates the session.

`SignCollectedControllerEvidence` accepts only the exact result retained by the
collector and uses the original enrolled controller key. It verifies the
signature returned by an external signer and rechecks session custody, history,
time and cancellation after signing. A changed draft, missing collection,
wrong key, expired evidence or lost session returns no attestation and closes
the session. Successful signing consumes the collected signing input. The
caller submits the envelope through the same session's signed
`controller-evidence` command, which independently checks the host's retained
recovery report. Signing does not transmit the command by itself.

The guarded standby-password primitive now checks the complete user inventory
before durable admission and again before its single update. It requires only
the enrolled application pairs and the installed `rootAdmin`/`pbmUser`, scoped
application privileges, SCRAM-SHA-256, the original administrator ownership,
loopback-only administrator restrictions, the exact PBM custom role and no
active or idle `rootAdmin` connection. Two passes must agree, and the inventory
digest is part of the mutation intent. These are read snapshots, not an exclusive
lock. The authority must still retain the operation/host gate and trusted runtime
through the mutation. As accepted by the security model, a human with host root
can bypass tool controls; this path cannot isolate itself from arbitrary root.

The private native preparation path now constructs its own authority from the
retained host session, current recovery and authenticated controller evidence.
It records the exact request, current owner, recovery, secret attestation,
target users and credential digest before the single password update. A separate
intent precedes the private TLS credential proof. Each record is create-only,
fsynced and checked by content and inode; a partial record or a reopened session
cannot authorize replay. The replacement password remains private in memory
and is released on refusal or closure. No password is written to this journal.

Preparation now returns a credential-free receipt containing the exact user
observations, credential proof, four journal hashes and record timestamps. Receipt
assembly checks the retained request, journal links and chronological order, and
returns an independent copy of the inventory. It supplies evidence only; it cannot
restore custody or authorize publication. Preparation and publication still bind
the same signed request: refreshing between them invalidates publication authority.
The shared verifier also checks provisioning authority, original user identities,
roles, databases, private address, administrative boundary and credential proof,
and recomputes the three downstream record hashes. Native preparation checks
this verifier before returning its receipt. The lifecycle stream now exposes the
preparation command; journaled controller dispatch remains to be connected.

Native publication now returns a credential-free receipt linking its durable
intent and acknowledgement to the exact signed request, preparation credential
proof and previous secret version. The shared verifier checks both journal hashes,
version identity and timestamp order against independently retained inputs. A
renewed request cannot accept this receipt. Assembly requires the session's pinned
journal files; copied or replaced files cannot restore custody. This receipt does
not replace fresh provider inventory or authorize restart or retirement. Publication
is available on the lifecycle stream; journaled controller dispatch and successful
live acceptance remain to be connected.

Full lifecycle consent has a separate `ApplicationRotationReviewV2` contract.
It binds manual restart, an explicit idle-consumer choice, restart/convergence
wait limits, retirement mode, and one to eight named HTTPS health checks expecting
200. Supported retirement policies are the documented 24-hour grace or an
explicit immediate lock. Other grace periods and automated hooks are not yet
supported by this contract. Queries, fragments, user information and escaped
health URLs are rejected; the execution layer must still verify destinations
and TLS without forwarding credentials or following redirects.

The V2 review permits waits from 30 seconds to one hour per phase, a health
budget from one to 300 seconds, and an interactive approval lasting at most four
hours. Its lifetime must cover both waits, health verification and the seven
minutes budgeted for preparation, proof, publication and retirement. The
24-hour grace does not extend this approval: delayed locking still needs a
separate durable, narrowly scoped reaper delegation. The approved steps include
two connection samples 30 seconds apart, disabling (never destroying) the old
secret version, subsequent health/PITR verification, active-slot documentation
and recovery derived from live state.

V1 preparation reviews retain their existing canonical bytes and 30-minute
maximum lifetime. Preparation and full-lifecycle approvals have distinct
constructors and accessors; neither silently changes the other's scope.
The signed host-request bridge preserves either review schema and its exact
policy under continuous ownership. Preparation-only and full-lifecycle stage
guards reject each other's approvals; neither widens the signed consent. Request
expiry, owner loss, cancellation or a signer failure prevents host dispatch.
The host independently binds the policy to the acquired plan digest and original
deployment history. Connecting lifecycle mutations and enforcing this policy
during execution remain unfinished.

OS Login and host-key observations remain valid for at most one minute and must
be explicitly refreshed before expiry. The original temporary certificate/access
limit still bounds the exchange, and signed requests retain their independent
two-minute expiry. The documented longer manual-restart/PITR waits still require
request and credential continuity plus retained handover state. Provider refresh
alone does not complete that orchestration or permit reads after retirement; the
retirement protocol currently permits only closure.

These paths have local tests, including authenticated SSH fixtures and
cancellation/race checks. They do not constitute successful native Linux or
live GCP rotation acceptance. The signed stream still exposes only read checks;
public mutation dispatch, consumer handover, retirement and
interruption recovery remain unfinished. There is no supported public rotation
command yet.

An internal publication step now consumes only the retained, proven standby
credential under full V2 lifecycle consent. It rechecks both user identities,
records a create-only publication intent, and sends one Secret Manager version
write without retries. A valid provider acknowledgement is recorded before
checking whether authority to continue has expired. Publication clears the
old one-version observation and the retained credential; subsequent stages need
fresh two-version evidence. The step remains disconnected from public dispatch
until durable handover and interruption recovery are implemented. Local tests
cover refusal without native authority, profile binding, journal integrity and
the HTTP primitive's no-retry and late-acknowledgement behavior; successful native
publication remains unverified.

Preparation intents now retain the exact controller-signed request envelope in
`HostApplicationRotationPrepareIntentV2`. Before the create-only intent write,
the host re-verifies the original enrolled key, request expiry and exact request
bytes. Unsigned parsed requests cannot supply this record. The saved signature
authenticates historical consent only; durable handover still requires fresh
cloud ownership, native custody, recovery and two-version observations. Existing
V1 records cannot supply signed consent or authorize a retry.

The retained native session can now inspect a completed publication journal with
`ObservePublication`. Its reader requires all six canonical records, intact
hash links, a controller-signed V2 request, and the same review, approval and
acquisition as the fresh session. It verifies historical consent at its original
recorded time; this does not prove continuous ownership across a disconnected
session or renew expired permission. Partial publication or preparation records
remain ineligible for automatic replay.

The inspection pins each journal file by content and inode, checks the original
secret-version receipt, and brackets fresh reads of every application's original
user pair and connection counts with current native and provider custody. The
selected users must match the recorded prepared state. The returned version
identities still need independent provider inventory and effective-access checks;
one connection sample cannot establish consumer convergence.

The signed stream exposes this inspection as `publication`, requiring full V2
lifecycle consent. The controller checks its request, original secret receipt,
new version identity, all original users, selected active/standby states and
freshness before calling an external validator, then checks freshness again
following the final provider read. Successful inspection clears prior
single-version recovery/evidence inputs. The bounded publication receipt can
include eight user pairs; other commands retain their existing smaller limits.
Handover, retirement, recovery and successful live acceptance remain required.

After a successful authenticated publication inspection, the internal controller
can extract an `ApplicationPublishedSecret` before closing the exchange. This
sealed value retains only the accepted history, request and publication digests
and the two exact version identities. It carries no live user, ownership or
permission evidence and has no public constructor or JSON deserializer. A process
restart requires another authenticated publication inspection.

`ObservePublishedApplicationSecretAccess` uses this historical identity record
for fresh two-version Secret Manager metadata and effective-access checks. It
requires both exact versions to remain enabled and the published version to be
latest, and rechecks local history custody before and after observation. The
record can outlive its original read session; provider evidence cannot. This
does not renew rotation consent or authorize handover, retirement or any mutation.

The native rotation custody now also accepts a controller-signed manual restart
acknowledgement. It binds the current request, saved publication digest and exact
published version, and admits the acknowledgement only within its short expiry
and the reviewed restart interval. The stated restart must follow publication.
This is operator testimony, not measured consumer convergence. Acceptance checks
native custody and publication history again; phase changes, refresh, failure
and closure discard the retained acknowledgement. The signed host protocol
exposes this read boundary; CLI orchestration, retirement, recovery and live
acceptance remain required before the rotation workflow is supported.

The controller's `SignManualRestart` method creates that signed testimony from
the session's verified publication. The caller must explicitly confirm the exact
numeric version selected by consumers and their restart time; `latest`, the old
version and a restart before publication are refused. The original enrolled key
signs once per publication inspection. Cancellation, expiry, clock reversal or
lost custody during signing returns no envelope and closes the session. Signing
does not invoke a restart or independently inspect consumer configuration, and
does not authorize retirement. Rollback still needs its own recovery operation.

The native `ObserveHandover` read consumes an admitted restart acknowledgement
and inspects publication and user connections under retained host custody. When
the first sample has zero old-user connections (active and idle) and positive
new-user connections, it waits at least 30 seconds before the second inspection.
The reviewed `allowIdle` choice permits zero new-user connections; it never
permits old-user connections. Ownership is revalidated during the wait. Both
samples must refer to the same publication and version identities. The first
sample remains historical, while the final sample bounds report freshness.

Nonconvergence is an observation, with no retirement authority. A new observation
attempt requires another fresh acknowledgement. The request, caller and reviewed
wait deadlines bound all reads and waiting; the implementation does not extend
them to accommodate slow reads. Cancellation or custody loss refuses the report.
This primitive and its semantic validator have local fixture coverage, including
timing, identity changes and refusal paths. Native live handover, CLI orchestration,
retirement, recovery and release acceptance remain pending.

The protocol and SSH transport require `restart-acknowledgement` before `handover`
and restrict both commands to V2 lifecycle reviews. A completed handover read
consumes the acknowledgement; a publication, recovery or refresh read also clears
it. The controller requires its own previously authenticated publication identity
before sending an acknowledgement. It verifies the exact signed acknowledgement
against the handover report and independently validates both samples before
exposing the report to the caller. Local SSH integration coverage includes a
real 30-second interval, refusal before transmission, report rejection and
callback isolation. This does not demonstrate live MongoDB or GCP acceptance.

Retirement inspection has a separate native MongoDB reader. It requires the
exact provisioning owner (`ctrldbOperation`), rotation ID (`ctrldbRotation`) and
BSON `lockAfter` date supplied from independently authenticated intent or
delegation. The expected UTC deadline must have millisecond precision. The
reader applies ordinary inspection's UUID-format, SCRAM mechanism, role,
privilege and restriction checks; its document digest includes the retirement
metadata. The caller must compare the returned UUID with original custody.
Ordinary inspection continues to reject this additional metadata.

An elapsed deadline does not establish that retirement occurred: an active user
is still reported active, and only verified empty roles establish authorization
locking. Missing users, unexpected metadata, mismatched deadlines and refused
reads are errors. This read-only prerequisite does not schedule or lock users.
The writer must preserve the provisioning owner when setting retirement metadata
because MongoDB replaces the entire `customData` field on update. See the
[MongoDB 8.0 updateUser contract](https://www.mongodb.com/docs/v8.0/reference/command/updateuser/).
The internal grace delegation, reaper and secret-version stages are described
below. Recovery/rollback, full orchestration and live acceptance remain unfinished.

The internal MongoDB retirement writer now supports the two reviewed database
transitions. `after-grace` preserves roles and records a 24-hour deadline at BSON
millisecond precision; `lock-now` also removes the old user's roles. Both preserve
the provisioning owner, add the rotation ID, and leave passwords and the new
user unchanged. They require both original slots to be active, zero old-user
connections, and new-user connections unless `allowIdle` was reviewed.

The caller must supply retained native mutation custody and durable intent;
grace mode additionally requires verified reaper delegation and readiness.
The writer refreshes UUIDs, authorization, administrative inventory and consumer
counts before one majority write, then verifies the old metadata/state, unchanged
new user, absence of old connections, and new-user connections unless the reviewed
idle exception applies. It then reads the same primary’s MongoDB cluster timestamp.
These ordered post-write observations are retained in both result modes. A missing
acknowledgement or failed readback returns no successful result and does not retry
or compensate. Local
driver-wire tests cover both modes and injected failures. Native custody,
controller journals and grace delegation are described below. This writer alone
does not provide the full rotation workflow or establish live acceptance.

A converged handover is retained privately by the native session and controller
as detached canonical bytes for the current request. Successful recovery clears
the consumed restart acknowledgement while preserving this history. A new
request, phase reset, failure or closure discards it. Native retention also
rechecks the original publication files and their identities. The historical
samples do not become fresh connection evidence and grant no retirement
authority: retirement still needs fresh recovery, provider and database checks.

Retirement read evidence now has a separate signed format and protocol phase.
The controller matches exactly the old and published enabled versions, with the
published version selected as latest, to fresh Secret Manager metadata and IAM
observations. It binds those observations and newly verified PITR object bytes
to the current request, retained recovery and canonical handover report. The
original one-version evidence cannot stand in for this two-version evidence.

The controller signs only its retained collected value with the enrolled key.
The native `retirement-evidence` command requires a lifecycle review, recovery
and privately retained handover/publication custody. Evidence expires at the
earliest applicable bound, at most 30 seconds after issue; a new recovery clears
it. This phase is read-only and does not invoke the retirement writer. Separate
owned controller entries dispatch the retirement stages described below. Rollback,
full CLI orchestration and live acceptance remain required.

The internal retirement journal is create-only and keeps its own strict file
inventory alongside the six publication records. File contents, permissions and
file identities remain pinned after each acknowledged, synced write. Partial,
unknown, missing or replaced records stop the operation; a new session cannot
restore mutation authority from either an intent or a completed result. Native
session revalidation checks this inventory even before retirement begins.

Verified retirement evidence retains a detached copy of the exact controller
signature envelope for the durable intent. Reconstructing a public draft
does not produce that envelope. The internal `lock-now` adapter retains native
host and operation custody, checks fresh recovery and signed two-version
evidence, and records the authenticated request, evidence, handover and exact
database transition before invoking the writer once. It verifies and journals
the resulting authorization lock; missing custody and ambiguous writes consume
the session and cannot retry. The lifecycle protocol reaches this adapter only
through `retire-now` after accepted evidence and explicit immediate-lock policy.
The public CLI execution workflow, rollback and live acceptance remain incomplete.

Immediate retirement now returns a credential-free receipt from the native
session's two pinned records. Assembly re-verifies the signed request and
retirement evidence against the enrolled controller key. The receiver compares
original provisioning authority, independently retained handover/recovery
inputs, exact users and inventory, fresh connection counts, administrative
boundary, timestamp order and the result hash. The old slot must be locked and
the new slot unchanged. Changed, missing or replaced journals cannot produce a
receipt or restore custody. This receipt proves only the database retirement
step. Secret disablement uses its separate owned controller stage; post-change
health, rollback and terminal release remain unfinished. The lifecycle route
does not establish live acceptance or a public rotation execution command.

The immediate receipt and grace scheduling result now use V2 schemas, as do
both durable result records. Matching controller and host builds are required;
V1 results cannot supply the mandatory post-write evidence. Validators reject
missing observations, changed identities, invalid connection counts, timestamps
out of order, and a primary clock more than 30 seconds from its observation.
Historical grace-worker reads validate these observations against their original
recording time; they do not treat them as current connection evidence.

The retained cluster timestamp follows the acknowledged database change and
both user and connection readbacks. It provides a boundary for a future check
that a finalized PITR chunk extends beyond that change. It does not prove that
such a chunk exists, verify its bytes, cover later Secret Manager changes, or
replace post-operation health and connection checks. Those checks and session
continuity remain required for complete rotation orchestration.

The internal native retirement target reader derives the complete user inventory
from original provisioning and selects old/new slots from the authenticated
handover. It carries the reviewed `lock-now` or 24-hour `after-grace` policy and
`allowIdle` value, then rereads both users and rejects changed UUIDs, ownership,
authorization state or document identity. Reads remain bounded by the current
request and original publication custody; this reader grants no mutation rights.

The grace executor must honor AUTO-17's recent-use rule: an old
user observed connected during the preceding five minutes stays unlocked and
raises `stale_credential_in_use`. The interactive two-sample handover cannot
replace that later check or the required independent durable delegation.

The retirement-aware administrative observer accepts an explicit list of expected
retirement slots. Each entry must match an original inventory user, including
role, databases and provisioning owner, and pins its rotation ID and exact
millisecond deadline. Both inventory passes check the retired user's privileges
and metadata; changed or missing metadata cannot fall back to the ordinary user
parser. Undeclared slots still use that strict ordinary parser. The full user
inventory, local-only administrators, PBM role and absence of administrator
connections remain required. This observer performs no writes and supplies no
reaper authority; it enables the native executor to inspect scheduled or locked
slots without weakening those checks.

The internal grace-lock writer now accepts only an expired deadline and fresh
active states for both exact slots. It reads the scheduled user's retirement
metadata, checks the complete administrative inventory, and refreshes both users
and old-user connections before a single majority roles-only update. The update
preserves the password and retirement metadata. Readback must prove the same old
UUID is locked and the new slot is unchanged; errors or ambiguous acknowledgements
produce no successful result and no retry.

Every old-user connection sample, including a nonzero sample that stops execution,
is passed to the required authority callback for durable recent-use tracking.
That authority must independently verify a signed delegation, enforce the last
five minutes of connection history, retain host/admin exclusion, and journal
intent and result. The internal native worker below now implements these callback
obligations. Durable scheduling admission, installation, alerts and the timer
remain incomplete. The grace writer is not exposed through the CLI and does not
make `after-grace` scheduling available.

The controller can now sign a separate grace delegation from its retained V2
`after-grace` review, authenticated handover and freshly collected retirement
evidence. It binds the original host authorization, approval, rotation, both user
IDs and the evidence digest. Its scheduling window ends with that evidence;
the native intent must start within the window and derive the 24-hour deadline.
The later action is explicitly limited to locking that exact slot, with the
five-minute recent-use rule. Locking the slot or changing its retirement metadata
ends this scope; it does not permit unlocking or retrying an ambiguous write.

Signing is single-use for the collected evidence and rechecks cancellation and
expiry around the signer. Native admission verifies the original enrolled key,
the separate signature domain and the exact retained handover/evidence before
holding the grant in memory. Admission now retains the private worker directories
and a read-only native systemd handle for the exact grace service and enabled,
waiting timer. Every custody revalidation checks unit bytes, directory and link
identities, manager ownership, overrides and pending daemon reloads. Drift
permanently invalidates that handle; admission never starts or repairs a timer.
A prior service failure alone does not invalidate the static service definition:
a tick during controller ownership can legitimately refuse. The timer must still
be enabled and waiting, and native admission still rejects unfinished records.
Renewed evidence, recovery, failure or closure clears the grant and closes both
readiness handles. The authenticated `grace-delegation` command now admits the
grant after `retirement-evidence` in the same V2 after-grace session. The controller
retains its exact signed grant and original recovery/handover bindings, requires
the matching retirement-evidence acknowledgement, and accepts only a `null`
admission receipt. Replay, changed payloads, expiry and recovery renewal invalidate
that admission. This read-only command does not schedule a metadata write.
The internal scheduling adapter installs the grant with the exact native
intent before changing retirement metadata. The installed host timer can only
consume a complete signed intent and verified result. The concrete executor must
still verify the original intent, current host/slot identities and durable recent
history; an independently valid signature alone cannot authorize execution.

The internal recent-use history store now keeps create-only, fsynced connection
samples in a private directory bound to the host authorization, signed delegation,
scheduling intent, original user UUID, replica set and node. Samples include both
active and idle connections. Restart reads reject malformed, partial, noncanonical,
foreign or noncontiguous records; a retained handle also pins each file's bytes and
inode. An interrupted observation is tracked by the native worker's
dispatch journal: these history files cannot prove that an unrecorded run succeeded.

Eligibility requires a five-minute baseline and a current sample no older than
30 seconds. A gap beyond the five-minute sampling cadence plus a 30-second
observation allowance starts a new baseline. Any positive sample within the last
five minutes, including the exact boundary, prevents locking; stale or missing
samples never count as zero use. The store retains evidence rather than silently
pruning it and refuses further writes at 16,384 samples. The worker returns failure
on capacity exhaustion. This store supplies evidence only; scheduling also requires
native admission and an installed, ready timer. Alert publication remains unfinished.

The internal scheduled-grace history reader now authenticates the original
controller request, retirement evidence and separate grace delegation together
with the recorded scheduling intent. It verifies historical consent at the
recorded admission time and derives the exact millisecond 24-hour deadline; the
interactive request remains expired when checked at worker time. User identities,
roles, databases, complete inventory, idle policy, recovery and connection evidence
must agree with the original scope. Both intent and completed scheduling receipts
are required, linked by hash and pinned by file content and inode. A lone intent,
changed receipt, foreign schedule file or result recorded outside its admission
window is refused.

These readers establish historical evidence only. They neither reinstall missing
retirement metadata nor prove that a delegation remains unconsumed. The native
scheduling writer and activation checks described below enforce the separate write
and installation requirements. No after-grace command is available through the
CLI yet.

The internal native grace worker now opens the original activated host, retains
its automation gate and verifies a fresh released cloud lock. It loads complete
signed scheduling history and the original provisioning receipt, then writes a
create-only dispatch record before reading either user or any connection sample.
It checks the scheduled metadata, original UUIDs and unchanged new slot, persists
current connection history, and defers while the grace period or recent-use rule
applies. The eventual lock uses the existing single-write, roles-only operation
under native callbacks that bind its exact intent and administrative inventory.

Dispatch, mutation intent and outcome files are linked and pinned. Incomplete,
partial or ambiguous runs block subsequent runs; no retry or journal repair is
performed. A verified lock or an already locked original slot writes a durable
terminal record before the final outcome. Restoring old retirement metadata
cannot revive that consumed scope. Missing or changed metadata leaves an
unresolved dispatch, which also prevents automatic reuse. Controller rotation
admission and automation quiescence now reject unfinished grace dispatches, so
releasing the process gate cannot hide an uncertain database command.

The worker requires pre-existing private `application-grace-work/connections`
and `application-grace-work/dispatches` directories. It creates neither its own
installation nor a scheduling grant. Its result identifies recent use, but alert
publication and controller scheduling orchestration remain unconnected. Activation
now creates these directories and installs a release-bound timer invoking the
`ctrldb-agent application-grace` command with only that directory writable. The
timer starts three minutes after boot and repeats one minute after each run ends.
Filesystem, binding, rejection and race tests cover the internal components;
successful native worker execution has not yet been demonstrated on a live
enrolled host. Grace retirement is not yet a supported CLI operation.

The internal native scheduling adapter now consumes one retained admission before
opening the database. It derives the two users and policy from authenticated
handover and the original receipt, revalidates current recovery, provider evidence,
exclusive ownership and worker readiness, and writes the canonical signed grant
and exact intent before the single metadata update. The original 24-hour deadline
comes from that intent; neither interactive expiry nor delegation scope is extended.
A verified result is stored separately and must load through the worker's existing
historical verifier. This path does not immediately remove the old slot's roles.

The scheduling namespace is create-only and pins acknowledged bytes and inodes.
Another controller cannot adopt even a completed journal to schedule again. Partial,
unknown or changed records stop subsequent automation and quiescence checks, so a
lost process gate cannot hide an uncertain metadata update. These completeness
checks grant no mutation authority; worker admission still independently verifies
signatures and current native scope. Local journal, binding and rejection tests
cover these boundaries; successful native scheduling still needs live evidence.
CLI orchestration and alert delivery remain unfinished.

Native completion now returns the exact pre-update observations, request and
delegation bindings, scheduled state, timestamps and durable record hashes. A
shared semantic verifier checks these against independently retained original
access and handover, including identities, roles, connection counts, command
timing and the approved deadline. It recomputes the result-record hash; the intent
hash identifies the signed wrapper checked by native custody. Neither hash grants
permission to retry. The existing SSH session remains read-only. The separate
`run-application-rotation-lifecycle-session` agent route requires V2 consent and
uses a distinct challenge. Only this route accepts `prepare`, after recovery and
controller evidence, followed by `publish`. Between preparation and publication,
only publication or signed closure is allowed: renewal and evidence refresh cannot
change the signed request. Preparation remains consumed after publication, even
if subsequent evidence changes the protocol stage. Lost or rejected responses
close the transport without retry. Generic controller `Exchange` rejects both
mutations before provider or host dispatch. The dedicated `PrepareStandby` and
`PublishPrepared` methods require the exact lifecycle approval, continuous
ownership and fresh controller evidence retained by the collector and signer.
Accepting a public signed evidence envelope alone cannot authorize either write.
Each method reserves a create-only intent, records dispatch before SSH, preserves
the result and any uncertain outcome, and records verification only after checking
the receipt against independent history and rechecking provider identity and
ownership. Existing or damaged journals cannot authorize adoption or retry.

Publication consumes the same session's verified preparation and original enabled
secret version; a caller-supplied preparation receipt is never accepted. After
publication, later publication observations and handover must match the exact
published version and native journal digest. Completed controller journals stay
pinned through request renewal and read-only continuation. Historical receipt
validation does not extend the expired write authority or authorize another write.
Fresh provider access checks, consumer restart and convergence remain separate.

Only the lifecycle route also accepts `schedule-grace`, after the
matching retirement evidence and grace-delegation stages. Scheduling permits only
signed closure afterward; a refused or lost response closes the session without
retry. The controller's explicit lifecycle opener checks the exact V2 approval;
generic `Exchange` remains read-only. Its separate `ScheduleGrace` method requires
continuous ownership of the request's acquisition and reserves a create-only
intent before admission reads. It persists dispatch before SSH, records received
results and exchange outcomes, and writes verified evidence only after built-in
result validation and final ownership checks. Missing, changed, partial or existing
journals forbid another attempt, including after an uncertain response.

The lifecycle route also accepts `retire-now` after accepted retirement evidence
under the reviewed `lock-now` policy. The controller's `RetireNow` method retains
the exact evidence signed from its own collection, requires its host admission,
and binds dispatch to current full lifecycle approval and continuous ownership.
Its create-only journal records intent and dispatch before SSH, then the result,
exchange outcome and independent verification of the original native receipt.
Changed journals, wrong policy, stale or substituted evidence and lost replies
refuse success and prevent retry. Generic `Exchange` cannot dispatch this write;
a completed retirement permits only signed host closure.

An internal controller step can now disable the exact previous Secret Manager
version after verified owned immediate retirement or grace scheduling. It requires
the same current
owner and lifecycle approval, retained original history and handover, fresh
recovery evidence, and two matching complete version inventories. Fresh access
checks retain the add-only host writer and configured readers; separate operator
checks require both version-disable and version-enable permission. The latter
preserves a prerequisite for rollback without performing rollback.

Re-enabling that version alone would not restore application access: consumers
using `latest` would still select the newer version. A future rollback must bind
the restart to the original numeric version, restore the original user's roles,
and cancel any pending retirement delegation before that user serves traffic.
It must verify consumers have switched back and application health before
locking the replacement user or disabling its version. Neither the current
restart acknowledgement nor the version-enable permission establishes those
conditions. This recovery workflow is not implemented; do not use a
re-enable-and-restart sequence as a rollback procedure. The required sequence is
specified in [WF-MDB-07a](../../docs/specs/mongo-gcp-cli/workflows/04-mongodb.md#07a--application-user-x-slots-ab).

The controller reserves a create-only intent, records admission and dispatch,
and sends one conditional Secret Manager disable request, through the official Go
client, for the numeric version and observed etag. It records the provider
response, or a redacted failure category when the outcome is uncertain, and
never retries that dispatch. Verification requires the old version to be disabled,
the new version to remain latest and enabled, unchanged other versions, and
unchanged secret identity, policy and role. This step reads no payload and never
destroys a version. Rollback, post-change health and the public rotation
execution command still need their orchestration. Local tests
cover the controller journal and the official client's request with a fake
provider transport; they do not establish live rotation acceptance.

`ObserveApplicationHealth` now checks the reviewed HTTPS endpoints after this
same session has successfully completed and verified old-version disablement.
Saved journal files alone cannot create that completion. The current lifecycle
approval, original ownership acquisition, session history and unchanged journal
remain required. Every endpoint must return the reviewed status (200), within
the shared health timeout and current request, approval and session deadlines.
Expiry refuses the observation; it does not extend those deadlines.

The dedicated client verifies TLS, follows no redirects, uses no environment
proxy or credentials, and closes responses without reading their bodies. Header
size is bounded. Returned evidence contains endpoint-name/target-digest pairs,
status codes, timings, the request and verified-disable digests, and final
ownership evidence. Errors expose no provider response details. Local TLS and
owned SSH fixtures exercise both retirement modes and refusal paths. These
observations do not establish current consumer connections, post-operation PITR,
rollback readiness or live acceptance; those remain separate completion checks.

Local protocol and SSH fixtures verify route isolation, durable dispatch ordering,
original-history result validation, refusal and loss of replies. These fixtures
substitute database execution and do not establish successful native Linux
retirement/scheduling or live acceptance. Full rotation orchestration still needs
session continuity, health/PITR checks, rollback, active-slot records, terminal
release, operator output and alerts.

The CLI exposes local `user rotate show --review <absolute-path> [--json]` and
`user rotate approve` for existing canonical V2 lifecycle proposals. Display
labels review validity separately from execution admission. Approval requires the
exact review hash, logical profile, account, project, environment, operation,
retirement policy and manual-restart acknowledgement; an idle-consumer allowance
requires matching explicit acknowledgement. Approval output is private and
create-only. Neither command authenticates saved observations, obtains host
credentials or mutates cloud resources. See [commands](commands.md#local-application-rotation-review-and-consent)
for usage. Owned review preparation is described below; full rotation execution
remains unfinished.

`ReadClient.ReviewOriginalApplicationRotation` now produces a V2 proposal for the
first rotation of an originally provisioned application profile. Its caller must
supply already approved and journaled SSH access. The producer checks original
creation and enrollment custody, current backup protection and permissions,
current secret metadata and effective access, and the installed application-user
inspection through fresh project, OS Login and pinned-host-key checks. It requires
the original active slot and an authorization-locked standby with no connections;
it cannot infer a later rotation history from live state.

The proposal binds the explicit lifecycle policy and consent duration without
inserting defaults. A separate evidence document retains the source, user,
secret-access and backup-protection hashes and observations. Its short deadline
is bounded by every contributing observation and the supplied access. The review's
longer consent expiry does not extend that evidence. Changed history, stale or
mismatched observations, cancellation and clock reversal reject the proposal.
This API creates no approval, credential, lock or mutation authority. Fresh
execution admission and full lifecycle orchestration remain separate work.
Owned inspection credential issuance and CLI review preparation are described
below. Local fixtures
exercise the pinned SSH reader and substitute provider observations; they do not
establish live acceptance.

The owned preparation path is `PrepareOriginalApplicationRotationReview`, exposed
by `user rotate review-prepare` in live-enabled builds. Its prior local proposal
and consent commands are `user rotate inspection-review` and
`user rotate inspection-approve`. The explicit `application-rotation-preview`
purpose is hashed into inspection consent and its steps; VM maintenance preparation
and consent commands reject that purpose, and rotation preparation rejects VM
inspection consent.

Preparation acquires the original environment's released control storage under
inspection ownership. It records a create-only intent, issues one journaled
short-lived administrator certificate, calls the read-only producer and records
its exact review, evidence, credential and ownership hashes before release.
Release requires the same process's live completion capability and unchanged
original records, credential journal and completed inspection. Saved completion
JSON or a terminal intent alone cannot authorize release. Missing or changed
records, expiry, ambiguous certificate or release responses prevent success and
preserve evidence without retry or adoption. The CLI publishes its review bundle
only after verified release; partial local outputs remain available for diagnosis.
Local provider fakes and SSH fixtures verify this workflow. Live-provider
acceptance and application rotation execution remain unfinished.

Rotation execution has a separate internal access boundary. Full V2 lifecycle
consent explicitly includes temporary OS Login administrator certificates;
`user rotate approve` requires `--accept-admin-certificate`, and `show` displays
the access level and five-minute maximum controller-use window. Older saved
approvals without this step cannot be widened into certificate authority.

The controller binds that consent to the original application receipt, exact
completion and enrollment, original active/standby users and unchanged source
records before reopening the original control bucket. The original apply plan
is used only at its historical approval time to identify that bucket. A rotation
approval alone cannot supply this original-storage authority. The checked
history remains attached through guarded control-access reads and lock readback.

Credential issuance requires the current rotation owner, two unchanged full VM
and permission passes, a fresh OS Login profile and the original pinned host key.
The one-shot journal records intent, admission, dispatch, result and readiness;
it retains hashes rather than certificate or private-key bytes. Actual provider
expiry may shorten the five-minute controller-use bound. Changed history,
identity or permissions, stale observations, cancellation, clock reversal and an
ambiguous signing response refuse a usable credential. Saved records cannot be
adopted or retried. These internal boundaries do not expose a rotation execution
command. A credential or terminal-intent record cannot release an unfinished
rotation; verified lifecycle completion and full orchestration remain required.
