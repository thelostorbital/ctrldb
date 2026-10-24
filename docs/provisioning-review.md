# Provisioning review commands

This development build can validate a single-node deployment manifest, inspect
GCP, and save an expiring provisioning review. Deployment execution is still
unavailable. A successful review does not grant permission to create resources.

## Validate and inspect

Validate locally before contacting GCP:

```sh
ctrldb validate --manifest environment.yaml --provisioning --json
```

Read the configured project's inventory with an explicit authenticated account
and absolute path to the installed Google Cloud CLI:

```sh
ctrldb provision preflight --manifest environment.yaml \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud --json
```

These commands do not log in, select a default account or project, or mutate
infrastructure. Local validation does not establish provider readiness.
Preflight reports its inventory scope and expiry; it does not prove creation
permissions or the absence of every indirect resource.

## Save and inspect a plan

```sh
ctrldb provision plan --manifest environment.yaml \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud \
  --plan-out deployment-review.json
ctrldb provision show --plan deployment-review.json
ctrldb provision show --plan deployment-review.json --json
```

Planning reads fresh inventory, the selected boot image, and inherited boot
metadata. It binds those observations and the candidate installation inputs to
the manifest. Existing targets, mismatched identities, stale observations, and
invalid provisioning inputs are rejected. Host settings outside the candidate
installation profile appear as explicit blockers. The output is created exclusively
with mode `0600`; an existing file is never overwritten. Ctrl-C cancels provider
reads, and observed cancellation prevents saving a successful review.

The application service accounts, `operatorServiceAccount`, and any service
account selected as `destructiveIdentity` must already exist in the configured
project inventory. Planning refuses missing identities before infrastructure is
created. The operator identity is required even when mutations use the human
account: backup protection checks evaluate its permissions too. CtrlDB does not
create these prerequisite identities, and their existence does not prove access
or replace the live backup permission checks.

To include the signed host executor in the review, add all five flags to
`provision plan`:

```sh
  --host-bootstrap /absolute/path/to/ctrldb-bootstrap \
  --host-bootstrap-sha256 <trusted-installer-sha256> \
  --host-release /absolute/path/to/host-release.tar \
  --host-release-key /absolute/path/to/release-public.pem \
  --host-release-key-sha256 <trusted-public-key-sha256>
```

Obtain the installer and public-key hashes from independently trusted release
metadata. The planner checks the exact installer bytes and the archive signature
locally before reading GCP. The saved plan binds the installer, archive, signed
manifest, public key, signature, version, and file count. It contains no artifact
paths or payload bytes. All flags are required together; invalid input produces
no plan. Omitting them permits infrastructure review but provides no host
installation authorization. A changed artifact requires a new plan and consent.
Only `0.1.1` and `0.1.1-dev` host bundles are accepted; development bundles do not
establish release readiness. This review does not install software.

`show` works offline. It verifies the saved document and reports whether its
original validity window is current, expired, or not yet valid. It does not
refresh observations or approvals. Create a new plan after expiry or a manifest
change. Keep the original private artifact: JSON output is a redacted display
and is not a substitute for the saved hashed document.

The review also reports `policySha256`, using the existing canonical policy
snapshot over `spec.policy`, `spec.capacity`, `spec.access`, and
`spec.gcp.identity`. This is the proposed policy fingerprint for comparison with
stored approval. It does not establish that approval. The full document hash
continues to bind infrastructure and every other saved-plan input.

The plan lists outstanding execution blockers. Software pins identify candidate
bytes; they do not establish security acceptance or successful installation.
`mutationReady` and `approvalReady` remain false. There is no usable
`provision apply` command in this build.

## Record local consent

After inspecting a current plan, record consent to its exact document hash:

```sh
ctrldb provision approve --plan deployment-review.json \
  --approve-plan <complete-document-sha256> \
  --account operator@example.invalid --project example-project \
  --approval-out deployment-approval.json --json
```

This offline command requires explicit matching account, project and full hash.
Both the plan and its original observations must still be current when consent
is recorded. It creates a new operation ID and a private, create-only approval
file containing the unchanged plan. An existing output is never overwritten.
The consent expires at the plan's original deadline; recording it does not
refresh provider evidence or extend the plan.

The JSON summary is a redacted display, not the saved approval artifact. It
reports `executionAdmission: "not-established"` and `liveApplyEnabled: false`.
Consent alone does not establish current credentials, permissions, stored
policy approval, spending or cleanup readiness. Execution remains unavailable
until those provider checks and the execution path are complete. If interruption
or expiry occurs after writing, preserve the artifact for inspection; the
command reports failure and never dispatches a cloud operation.

## Reviewed storage pricing profiles

New plans record the intended regional Standard, flat-namespace bucket shape
for audit, control, backup, and the independent DR location. These profiles bind
bucket names and locations to the plan; they do not attest deployed settings,
retention protection, IAM, or safe cleanup. Older plans remain readable but must
be regenerated before using profiles that they did not originally contain.

A Standard storage profile does not price objects after an Archive transition.
Cost forecasts must account separately for lifecycle changes, retained versions,
soft-deleted data, retention tails, and independent copies. Use the explicit
forecast below to include regional Standard capacity and
operation costs in `provision cost`.

## Review compute and disk costs

```sh
ctrldb provision cost --plan deployment-review.json \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud \
  --seconds 2678400 --json
```

This read-only command refreshes the deployment inventory and public USD Compute
pricing catalog. The inventory must match the saved plan; prices remain valid
only until their original observation deadline. It requires the Cloud Billing
API to be enabled and does not enable it automatically.

The result is a **compute and disk subtotal**, not a complete deployment estimate
or approval. Networking, backup storage, replication, logging, secrets, and other
charges are not included. The subtotal cannot establish compliance with the
manifest's monthly cost ceiling.

`--seconds` explicitly describes one continuous charged interval (at least 60
seconds); the example is 31 days. No month length, shared free allowance, or
committed-use discount is assumed. Disk quantities use allocated capacity, not
filesystem usage. Repeated starts and temporary restore workloads need separate
intervals. Component pricing currently supports predefined non-shared E2 shapes
and zonal standard, balanced, or SSD Persistent Disk. Unsupported shapes,
changed inventory, missing prices, cancellation, and expired observations fail
without a partial successful estimate. No resources are created.

## Add an explicit NAT forecast

Supply all four NAT inputs to include public NAT in the same subtotal:

```sh
ctrldb provision cost --plan deployment-review.json \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud \
  --seconds 2678400 --nat-assigned-vms 1 --nat-external-ips 1 \
  --nat-inbound-bytes 1073741824 --nat-outbound-bytes 1073741824 --json
```

These numbers are an illustrative forecast, not defaults or observed allocations.
Choose the VM and allocated external-IP counts and traffic in each direction for
one continuous interval. Both traffic directions incur NAT processing charges.
The current profile supports 1–32 assigned VMs; changing counts over time
requires separate intervals. An automatically allocated NAT does not guarantee
that it will use the forecast IP count.

The command reads the public Networking catalog and binds the result to the
saved router request and all four assumptions. Compute, disk and NAT evidence
must all remain fresh when the result is emitted; a failed or stale component
produces no successful partial output. Without the four flags, the command
retains its compute-and-disk-only output.

Without a storage forecast, the combined result still excludes backup and DR
storage. Outbound network transfer, replication, logging, secrets and other
services also remain unpriced.
It cannot authorize deployment or prove compliance with the monthly ceiling.

## Compare an explicit month with the proposed ceiling

When requesting all eleven component groups together, also supply the backup
growth forecast. CtrlDB checks the original provider quotes against one project,
plan and duration, including escrow capacity, DR-copy coverage and restore NAT
lifetimes. Without a verified free-route breakdown, the internet forecast must
cover all NAT outbound bytes. A mismatch stops the command before it prints a
combined estimate. These consistency checks do not establish complete workload
coverage or authorize deployment; the output still identifies that limitation.

New review plans pin the selected machine's observed CPU/memory shape. Pricing
refreshes that shape and checks for collisions with the proposed resource names.
Unrelated autoscaling in the project can proceed without invalidating the cost
projection. A changed selected shape or an occupied target still stops pricing.
Older plans without this pin require unchanged project inventory; regenerate
those plans if unrelated inventory changes cause a refusal.

To bind the forecast to local deployment consent, add
`--review-out deployment-cost-review.json` when requesting all eleven groups
and `--cost-month`. CtrlDB writes the exact checked forecast once, with mode
0600; an existing file is never overwritten. This private file contains the
original account/project references and pricing assumptions. Keep it private.
The ordinary terminal/JSON output remains a display report.

Inspect the private forecast, then obtain its exact byte checksum:

```sh
shasum -a 256 deployment-cost-review.json
ctrldb provision approve --plan deployment-review.json \
  --approve-plan <reviewed-plan-sha256> \
  --account operator@example.invalid --project example-project \
  --cost-review deployment-cost-review.json \
  --approve-cost <reviewed-cost-sha256> \
  --approval-out deployment-approval.json
```

A forecast's price quotes stay valid for 60 minutes from their first catalog
read, never past the plan's review window. Resource and permission
observations keep their five-minute bound. The plan’s fixed review window and
the forecast must still be current when
cost-bound consent is recorded. Saved plan observations can expire during
pricing; the consent summary explicitly reports their status. The original
observations and plan deadline remain unchanged, and execution requires fresh
provider checks. Expired forecasts, different plan hashes and estimates above an
enforced monthly ceiling are refused. Regenerate the review if it expires;
never edit timestamps. The approval binds the exact forecast bytes and hash to
the operation. It does not import saved prices as live provider evidence, prove
complete workload coverage, guarantee a final bill, or enable deployment apply.

Storage bootstrap also requires an explicit consequence choice. With cost
consent, `provision approve` accepts these four flags together:

```sh
--guard-policy reviewed-guard.json --approve-guard <exact-file-sha256> \
--retain-bootstrap-buckets --trust-guard-administrators
```

The guard file is a private JSON readback of an existing project deletion-deny
policy. The provider gate checks its exact identity and settings again; these
flags neither install nor change that policy. The operator accepts that trusted
administrators preserve it during the operation. Retention consent applies to
the exact audit/control buckets in the approved plan, including indefinite
retention after an interrupted or unsuccessful bootstrap. Preserve the operation
records and investigate before any cleanup; this is not permission to delete
an existing bucket or retry an uncertain insertion. Retained data can continue
to incur storage charges. The later irreversible audit-retention lock requires
its own checked execution step. Recording these choices does not enable apply.

To check a later price observation against this approval, repeat the same
`provision cost` command and forecast inputs with
`--approval deployment-approval.json`. All eleven groups and `--cost-month`
are required. CtrlDB obtains new provider prices and rejects changed workload
quantities, a different project, expired approval, or a subtotal above the
approved estimate (and any enforced monthly ceiling). Lower prices are allowed.
The original quote may have expired; it remains a reviewed proposal, not current
provider evidence. JSON output uses `DeploymentCostApprovalReviewV1`, includes
the fresh forecast, and reports execution admission as `not-established`.
A mismatch requires a new forecast review and approval. This read-only check
neither changes infrastructure nor extends the approval deadline.

Add `--cost-month 2026-09 --seconds 2592000` to compare the requested component
forecast with the saved manifest's monthly ceiling. The duration must exactly
match that UTC calendar month; February and leap years are handled explicitly.
No hourly extrapolation or default month length is used. All workload counts
must cover that same duration. The month defines the duration basis, not a
historical billing period: the command uses current list prices and does not
guarantee future rates.

With `--json`, the command emits `ProvisioningMonthlyCostReviewV1`, preserving the
original component forecasts and earliest price expiry. It compares integral
micro-USD amounts against the manifest ceiling rounded down to micro-USD. An
above-ceiling subtotal returns exit 3 when `enforceCostCeiling` is true; when
false, it reports the excess and returns exit 0. Missing or expired evidence
produces no comparison output.

A subtotal at or below the proposed ceiling still has
`spendingAdmission: "not-established"` and `completeDeploymentEstimate: false`.
The manifest value is a proposal, not the approved policy stored in the control
bucket. This read-only comparison cannot authorize provisioning, prove monthly
compliance, or place a hard cap on a cloud bill. Without `--cost-month`, existing
cost output formats are unchanged.

## Add an explicit storage forecast

Add `--storage-forecast storage-forecast.json` to `provision cost`, with or without
the NAT flags. The file must contain exactly the four saved bucket IDs and the
exact `planSha256` from the private saved plan. Its `seconds` must match the CLI
interval. All five counts are required for every bucket, including explicit zeros:

```json
{
  "schema": "StorageForecastV1",
  "planSha256": "REPLACE_WITH_THE_SAVED_PLAN_SHA256",
  "seconds": 2678400,
  "buckets": [
    {"resourceId":"audit","liveBytes":1048576,"noncurrentBytes":0,"softDeletedBytes":0,"classAOperations":1000,"classBOperations":100},
    {"resourceId":"control","liveBytes":1048576,"noncurrentBytes":1048576,"softDeletedBytes":0,"classAOperations":1000,"classBOperations":1000},
    {"resourceId":"backup","liveBytes":1073741824,"noncurrentBytes":1073741824,"softDeletedBytes":0,"classAOperations":1000,"classBOperations":1000},
    {"resourceId":"dr-backup","liveBytes":1073741824,"noncurrentBytes":1073741824,"softDeletedBytes":0,"classAOperations":1000,"classBOperations":1000}
  ]
}
```

These illustrative numbers are not recommended workloads or defaults. Bytes
represent disjoint billable live, noncurrent and soft-deleted states held for the
whole interval; operation counts are totals for that interval. Include retained
versions, holds, cleanup tails and the independent DR copy. Use separate intervals
when quantities or storage classes change. This forecast does not observe usage,
enforce retention or bound future storage growth.

The command reads the Cloud Storage catalog for each distinct saved region.
It requires prices for all four buckets even when usage is zero. Missing fields,
duplicates, unknown keys, foreign plans and mismatched durations fail before
provider calls. A missing price, stale component, cancellation or sum overflow
produces no successful partial result. The combined receipt preserves the
forecast and each bucket's regional quotes with their original expiry.

This remains an incomplete subtotal: transfer, replication, other storage classes,
logging, secrets and other services are excluded. It cannot authorize deployment
or establish compliance with a monthly ceiling. Without storage or Logging/Secret
Manager inputs, the existing compute/disk and optional NAT output formats remain
unchanged.

## Check retained backup growth

Add `--backup-growth-forecast backup-growth.json` together with
`--storage-forecast` and `--dr-copy-bytes` to check that their quantities cover
the same explicit backup workload:

```json
{
  "schema": "BackupGrowthForecastV1",
  "planSha256": "REPLACE_WITH_THE_SAVED_PLAN_SHA256",
  "seconds": 2678400,
  "startingHomeBytes": 1073741824,
  "startingDRBytes": 1073741824,
  "baseBackupCount": 1,
  "bytesPerBaseBackup": 536870912,
  "pitrBytes": 268435456,
  "otherNewBytes": 268435456
}
```

All fields are required, including explicit zeros. These illustrative inputs add
1 GiB to each bucket, bringing its minimum capacity to 2 GiB. The starting counts
include all existing live, noncurrent and soft-deleted data. No retention policy
or hold grants a deletion credit. Each backup bucket's storage forecast must
cover this end-of-interval capacity for the whole interval; DR copy bytes must
cover at least the newly generated bytes. Each bucket also needs at least one
Class A operation per base backup, plus one each for nonzero PITR and other data.
Actual multi-object backups, retries, listing/reads, additional versions and
pending copies require larger explicit forecasts.

Mismatched plans, intervals, insufficient capacity, write counts or copy bytes
are rejected before provider calls. The storage receipt includes the accepted
`backupGrowthForecast` without changing its prices or extending their expiry.
This checks input consistency only: it does not observe PBM, validate a backup
schedule or continuity, preview safe deletions, enforce growth limits, or make
the deployment estimate complete.

## Add the home-to-DR copy forecast

With `--storage-forecast`, add `--dr-copy-bytes 1073741824` to price an
illustrative total of 1 GiB copied from the saved home backup bucket to its DR
bucket during the same interval. The CLI derives both locations from the plan;
there is no caller-selectable tariff area. The count is a total, not bytes per
second. Explicit zero still requires a valid route and current price.

Include copy rewrite, listing and metadata operation counts in the relevant
bucket forecasts. This flag covers transferred bytes only and does not add those
operations a second time. It does not prove that a copy ran, that the DR bucket
is protected, or that data can be restored.

Both endpoints must have current regional Standard capacity prices. Unknown
locations, ambiguous tariff areas, contradictory provider geography and malformed
SKUs are rejected. Mexico's tariff-area mapping remains unresolved. Some
Africa-related routes are also refused because the provider catalog has missing
or duplicate geographic coverage; those limitations must be resolved before
claiming full regional support. The command never substitutes a guessed or free
rate. Without the flag, DR transfer remains excluded from the subtotal.

All requested components must remain fresh when the result is emitted. The
combined estimate remains incomplete and cannot authorize deployment or prove
compliance with a spending ceiling. See [Storage Transfer pricing](https://cloud.google.com/storage-transfer/pricing)
and [Cloud Storage network pricing](https://cloud.google.com/storage/pricing#network-pricing)
for the distinction between regional-bucket copies and internal dual-region
replication charges.

## Initial private application path

New reviews include a logged TCP 27017 firewall targeting the host service
account. Application profiles must use `vpc-app`, explicit same-project client
VM service accounts, and `read` or `readWrite` roles on named non-system
databases. Up to ten distinct client service accounts can be combined across
profiles. Empty sources, CIDR/tag selectors, cross-project identities, host
identity reuse, system databases, and administrative application roles are
rejected by this initial provisioning path.

Before a grant can execute, the client identities and their attachment to the
same VPC must be verified. A firewall request does not create database users,
prove TLS connectivity, or authorize deployment. Older plans without the
application firewall body must be regenerated before this grant can be used.

## Check disk prerequisites

Run the command with a current saved plan:

```sh
ctrldb provision check-disks --plan plan.json \
  --account operator@example.invalid \
  --gcloud /absolute/path/to/gcloud --json
```

The command checks both planned disks for absence, complete effective
creation/label permissions, and the pinned boot image. It rereads the boot image
and checks project identity across each sequence. Both receipts must remain
fresh before output; a failure produces no partial success document.

The result is read-only evidence with a shared expiry. It does not approve
insertion, reserve names, establish creation custody, or authorize cleanup.
`provision apply` remains unavailable until its execution prerequisites are
complete.

Both disk receipts must identify the same numeric GCP project identity. A changed
project identity stops the command without emitting a partial result.

## Check network prerequisites

Run this read-only check with a current saved plan and the account named in it:

```sh
ctrldb provision check-network --plan deployment-review.json \
  --account operator@example.invalid \
  --gcloud /absolute/path/to/gcloud --json
```

The command checks the reviewed network's absence on both sides of an effective
creation-permission decision, then confirms the numeric project identity again.
Missing permission, a name collision, changed identity, stale evidence, or an
interrupted read fails without a success receipt. The JSON result binds the
plan hash, account, project number, permission evidence, and expiry. Its
`mutationAuthorized` field is always `false`: this observation does not reserve
the name, grant approval or custody, or enable `provision apply`.

## Add Logging and Secret Manager forecasts

Supply all five inputs, including zeros, to add these charges to any of the cost
reviews above:

```sh
ctrldb provision cost --plan deployment-review.json \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud \
  --seconds 2678400 --log-ingested-bytes 1073741824 \
  --log-additional-retention-bytes 0 --secret-active-version-replicas 4 \
  --secret-access-operations 1000 --secret-rotation-notifications 0 --json
```

These are illustrative assumptions, not defaults. Ingested bytes include every
billable ordinary log-bucket copy. Additional-retention bytes represent constant
capacity billed beyond the included retention period for the stated interval;
use separate intervals when capacity changes. Vended Logs use a separate tariff
and are excluded. See [Logging pricing](https://cloud.google.com/products/observability/pricing).

Count both enabled and disabled secret versions in every billed replica location;
automatic replication counts as one location. Access and rotation counts are totals
for the interval. Rotation notification charges exclude Pub/Sub delivery. Destroyed
versions and management operations are not billed by Secret Manager. See
[Secret Manager pricing](https://cloud.google.com/secret-manager/pricing).

The `protectionServices.initialEscrowCoverage` result compares the forecast with
one initial version of each of the four reviewed recovery secrets in each
configured replication region. It reports `covered`, `insufficient`, or
`unavailable` when the plan lacks supported escrow configuration. A known floor
appears as `minimumVersionReplicas`. For example, two replica locations require
at least eight version replicas. An insufficient forecast remains visible as a
partial estimate; it cannot establish escrow cost coverage. Later versions,
retries, application secrets and retention beyond this interval need additional
forecasts. This check does not cap usage or establish complete spending admission.

The command reads both complete public catalogs and requires all five prices,
even for zero usage. It uses the catalog's time-unit conversions, rounds each
component upward, and does not deduct shared free allowances. All requested
components must remain fresh. Missing or ambiguous rates, mismatched identity,
negative counts, expiry, cancellation and overflow prevent successful output.

With these flags, JSON uses `PlannedInfrastructureAndServicesCostV1` and includes
`protectionServices`, its usage assumptions and original scoped quotes. Existing
output formats remain unchanged when these flags are absent. The total is still
incomplete: monitoring, other transfer routes, other storage classes and other
services need separate pricing. It does not authorize deployment or prove that
the monthly ceiling will be met.

### Monitoring forecast

Add both `--monitoring-metric-bytes` and `--monitoring-query-units` to
`provision cost` to include byte-metered metric ingestion and eligible external
read queries over the requested `--seconds` interval. Both are explicit totals,
including zero; the interval does not multiply either quantity. For example:

```sh
ctrldb provision cost --plan deployment.plan.json \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud \
  --seconds 3600 \
  --monitoring-metric-bytes 800 --monitoring-query-units 10 --json
```

Metric bytes mean billable metric volume, not network payload bytes. Query units
are the sum of `max(1, time series returned)` for each billable external query;
free console queries, writes and reads that cannot return time series are
excluded. See Google's
[Monitoring billing rules](https://cloud.google.com/products/observability/pricing).
The reader selects the current `Metric Volume` and `Time series billed count`
catalog rates, never the obsolete unpriced `Monitoring API Requests` entry.
Shared free allowances are not deducted, and each component rounds upward.

The combined `PlannedInfrastructureAndServicesCostV1` output includes a
`monitoring` receipt containing the assumptions and both source quotes. All
selected components must remain current before output. Missing rates are errors,
even for zero usage. Sample-based ingestion, uptime/synthetic checks and
alert-policy charges are excluded. This remains an incomplete forecast, not a
spending cap, delivered-alert verification or authorization to apply.

### Audit Archive forecast

Use `--audit-archive-forecast audit-archive.json` with `provision cost` to price
Archive data under the saved audit bucket's lifecycle policy. The file must name
that plan's document SHA-256 and the same `--seconds` interval. Every field is
required, including explicit zero counts:

```json
{
  "schema": "AuditArchiveForecastV1",
  "planSha256": "<documentSha256 from provision show>",
  "seconds": 3600,
  "liveBytes": 1048576,
  "noncurrentBytes": 0,
  "softDeletedBytes": 0,
  "classAOperations": 10,
  "classBOperations": 10,
  "retrievalBytes": 1048576,
  "earlyDeletedBytes": 0,
  "earlyDeleteRemainingSeconds": 0
}
```

Live, noncurrent and soft-deleted bytes describe separate, constant billed
capacities for this interval. Include billed metadata. Forecast Standard bytes
before transition separately; do not count the same bytes as both Standard and
Archive during the same time. This command does not predict lifecycle timing.
Operation counts include applicable transitions and reads; retrieval and network
transfer are separate charges.

The two early-deletion fields describe one hypothetical cohort with the same
remaining billable minimum duration, after any soft-delete retention credit.
The remaining duration is explicit and bounded to 365 days. Use separate
forecasts for cohorts with different ages. These assumptions do not authorize
deletion or imply automatic cleanup. See Google's
[minimum storage duration rules](https://cloud.google.com/storage/pricing#minimum-storage-duration).

The `auditArchive` receipt preserves all five catalog quotes and the input
assumptions. Missing rates fail even for zero usage. The combined subtotal uses
the earliest selected quote expiry and remains an incomplete deployment
estimate; it cannot authorize apply or establish compliance with the cost cap.

## Premium internet transfer forecast

Add `--internet-outbound-bytes 1048576` to `provision cost` to price total
outbound bytes over the requested interval. This includes outgoing requests
and responses sent to internet clients; downloaded response bytes are inbound
traffic. Specify the full forecast, including bootstrap and maintenance traffic.
The count is not multiplied by `--seconds`. When NAT pricing is also requested,
its outbound-byte forecast must cover these internet bytes.

New plans explicitly select `PREMIUM` for automatically allocated NAT addresses.
Older plans with no tier remain inspectable; regenerate them for this estimate.
An omitted tier otherwise follows the project's mutable default, as documented
by the [Router API](https://docs.cloud.google.com/compute/docs/reference/rest/v1/routers).

The estimate requires all 14 supported destination tariffs from the current
Compute catalog for the planned source region. It applies each tariff's highest
marginal rate to the total bytes, then uses the highest resulting charge.
It does not sum those alternative destinations or assume a free allowance.
Missing, ambiguous, expired, or changed tariff shapes stop the estimate.
The `premiumInternet` receipt preserves every candidate quote and the basis
`maximum-destination-charge-for-total-bytes`.

This is a conservative forecast for the specified bytes, not a traffic limit.
NAT processing, private/inter-region traffic, network-log generation and storage,
and other service charges remain separate. It does not price Standard Tier,
VPN, CDN or peering routes and does not authorize deployment. See
[Google's network pricing](https://cloud.google.com/vpc/network-pricing).

## Network log costs

The reviewed administrative firewall enables logging. Include its charges with
all three explicit inputs (including zeros):

```sh
--network-log-generated-bytes 1048576 \
--network-log-stored-bytes 2097152 \
--network-log-additional-retention-bytes 0
```

Generation counts network log records before exclusions. Excluding a record
from Logging does not remove its generation charge. Storage counts every
chargeable Logging bucket copy; two copies can therefore cost more than the
original generated volume. Additional retention is the constant stored capacity
billed beyond the included retention, including records from earlier intervals.
Only that capacity is multiplied by `--seconds`; generation and storage inputs
are total bytes for the interval, not per-second rates.

The `networkLogs` receipt contains all three current tariffs and their usage
quantities, and requires both Networking and Logging catalogs even for zero
usage. Keep these bytes out of ordinary `--log-ingested-bytes` and
`--log-additional-retention-bytes` to avoid double counting. Export destinations
such as Cloud Storage or Pub/Sub have separate charges. See
[Network telemetry pricing](https://cloud.google.com/vpc/network-pricing#network-telemetry)
and [Logging pricing](https://cloud.google.com/products/observability/pricing).
This remains a partial estimate, not observed consumption or a spending cap.

## Private VM transfer forecast

Add `--compute-transfer-forecast compute-transfer.json` to `provision cost`:

```json
{
  "schema": "ComputeTransferForecastV1",
  "planSha256": "<documentSha256 from this saved plan>",
  "seconds": 3600,
  "interzoneBytes": 1048576,
  "routes": [
    {"sourceRegion": "us-central1", "destinationRegion": "us-east1", "bytes": 2097152},
    {"sourceRegion": "us-east1", "destinationRegion": "us-central1", "bytes": 1048576}
  ]
}
```

These illustrative routes assume the saved deployment's home region is
`us-central1`. Every route must connect that reviewed region to a different
region. Supply total bytes for the interval, separately for each direction;
bytes are not multiplied by seconds. Up to 32 distinct directed routes are
accepted. `interzoneBytes` totals charged VM traffic in both directions between
zones of the home region. Include application, bootstrap and restore traffic
where applicable. All keys and zero quantities are required; `routes: []`
explicitly forecasts no regional traffic. Negative, fractional, duplicate,
unknown, missing or foreign-plan inputs are refused.

The forecast covers private VM traffic within the deployment project and VPC.
Each regional route retains both the outgoing and incoming tariff, selected
from current directional catalog metadata. Missing or ambiguous rates refuse
output even for zero bytes. The receipt sums both endpoint charges; it does not
assume an incoming rate of zero. Same-region routes are refused: use the explicit
interzone total instead. The forecast does not establish that a route exists or
that traffic qualifies for free same-zone transfer. See Google's
[VPC network pricing](https://cloud.google.com/vpc/pricing).

Storage-to-VM downloads, DR bucket copies, Premium internet, NAT, VPN, peering,
traffic between two peer regions and interzone traffic outside the home region
are outside this component. Keep them separate; do not count the same transfer
twice. The combined receipt includes `computeTransfer`, preserves the earliest
quote expiry, and remains `completeDeploymentEstimate: false`. It cannot
authorize deployment or enforce a spending cap.

### Catalog freshness within one cost command

A cost command can reuse a complete provider catalog for the same explicit
account, project, region and service. It retains the original observation time
and deadline; selecting another tariff never extends that window. Catalogs are
held only in that command's memory. Another invocation performs fresh discovery.
Inventory and permission reads are not cached. Cancellation, clock rollback,
identity changes or failed acquisitions prevent a combined result; expired
catalogs are not silently replaced during a partially completed estimate.

## Isolated restore VM and disk forecasts

Supply all three inputs to include temporary targets with the reviewed primary
host's machine type, boot disk, data disk, zone and allocated capacities:

```text
--restore-runs 2 \
--restore-compute-seconds-per-run 300 \
--restore-disk-seconds-per-run 600
```

These are illustrative assumptions, not default restore durations. Each run
includes a VM plus separate boot and data disks. VM lifetime must be at least
60 seconds per run, including installation and verification. Disk lifetime must
cover the VM lifetime and any delay before verified cleanup. The result charges
the full per-run lifetimes, even if cleanup extends beyond `--seconds`. Rates
are rounded upward per component per run before multiplying by the run count.
An explicit zero run count still requires valid per-run lifetimes and all rates.
See Google’s [VM billing rules](https://cloud.google.com/products/compute/pricing)
and [disk pricing](https://cloud.google.com/compute/disks-image-pricing) for the
minimum VM charge and storage charges until disk deletion.

This component supports only a target matching the reviewed primary profile;
it does not price resized targets, projected datasets, another zone, regional
rebuilds, snapshots, or a different machine family. No restore is created by
this command. The forecast neither limits runtime nor proves cleanup will work.
A matching current primary-infrastructure observation is required, and all
receipts preserve the earliest evidence deadline.

Include restore NAT, internet/private traffic, bucket requests/downloads,
logging, monitoring and secret usage in the corresponding forecasts separately.
When NAT is included and the run count is positive, `--nat-assigned-vms` must
be at least two to cover the primary plus a restore VM. Its total assigned-VM
seconds must also cover the primary interval plus every restore's full VM
lifetime, including time beyond the forecast interval. For example, a one-hour
interval plus one two-hour restore needs at least three assigned-VM hours;
a two-VM, one-hour NAT forecast is rejected before provider reads. This is an
aggregate pricing check, not proof of allocation or sufficient concurrency.
Higher concurrency requires a larger explicit count. `restoreCapacity` adds
only VM/disk charges.
The combined estimate remains incomplete and cannot authorize deployment.

## Host resource identity reads

`provision show` displays the attached host service account and its exact VM,
boot-disk and data-disk read targets. JSON reports these in `hostResourceReads`.
The native boot observer needs `compute.instances.get` on the VM and
`compute.disks.get` on each disk, as specified by Google's
[instance GET](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/get)
and [disk GET](https://docs.cloud.google.com/compute/docs/reference/rest/v1/disks/get)
APIs. Operator access does not establish access for the attached host account.

These requirements are reconstructed from the validated manifest and bound to
the saved plan. They do not grant access, represent the complete host IAM
policy, or prove effective permissions. Runtime still needs fresh permission
checks and the original numeric resource identities. Live apply remains blocked.
