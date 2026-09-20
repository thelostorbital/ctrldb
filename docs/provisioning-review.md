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
