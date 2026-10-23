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
policy, writer-role and version-inventory reads. Changed state, expired evidence
or replaced local history fails the result; later reads do not renew its expiry.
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
`revalidate`, `recovery`, `refresh`, `controller-evidence` and `finish`. Unknown
commands, replay, pipelining, changed enrollment, expiry and disconnect terminate
the session and release its native custody. Command deadlines bound individual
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
host key. It preserves the earliest provider/access expiry for the whole session.
Each command is bracketed by fresh project identity and unchanged local history;
receipt validation and the final provider read remain inside the signed command's
deadline. Changed history, rollback, cancellation or expiry closes every copy.
Request renewal cannot extend the original provider bounds. No credential or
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

The retained GCP exchange is still bounded by its original OS Login and host-key
observations (at most one minute), even when the review is valid for hours.
Request renewal does not extend those observations. The documented manual
restart wait therefore requires durable handover state and fresh authenticated
exchanges; a longer review alone does not make that workflow executable.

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
