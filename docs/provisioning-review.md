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

`show` works offline. It verifies the saved document and reports whether its
original validity window is current, expired, or not yet valid. It does not
refresh observations or approvals. Create a new plan after expiry or a manifest
change. Keep the original private artifact: JSON output is a redacted display
and is not a substitute for the saved hashed document.

The plan lists outstanding execution blockers. Software pins identify candidate
bytes; they do not establish security acceptance or successful installation.
`mutationReady` and `approvalReady` remain false. There is no usable
`provision apply` command in this build.

## Reviewed storage pricing profiles

New plans record the intended regional Standard, flat-namespace bucket shape
for audit, control, backup, and the independent DR location. These profiles bind
bucket names and locations to the plan; they do not attest deployed settings,
retention protection, IAM, or safe cleanup. Older plans remain readable but must
be regenerated before using profiles that they did not originally contain.

A Standard storage profile does not price objects after an Archive transition.
Cost forecasts must account separately for lifecycle changes, retained versions,
soft-deleted data, retention tails, and independent copies. Storage costs are not
yet included in `provision cost`.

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

The combined result is still incomplete: outbound network transfer, backup and
DR storage, replication, logging, secrets and other services remain unpriced.
It cannot authorize deployment or prove compliance with the monthly ceiling.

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
