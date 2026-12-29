# Development quick start

CtrlDB is not ready for production. Default builds refuse live mutations;
explicitly enabled development builds support the guarded workflows below.
The complete single-node path has not passed live acceptance. This guide is a
workflow map, not approval to create infrastructure.

## Check the build and inputs

Install and verify a development archive using [distribution](distribution.md).
Set up Application Default Credentials and a supported Google Cloud CLI as
described in [Google Cloud access](distribution.md#google-cloud-access).
Check the binary's version and validate your complete manifest locally:

```sh
ctrldb version
ctrldb validate --manifest /absolute/path/environment.yaml --provisioning --json
```

Supply your own manifest with an explicit account, project, region, zone,
private network ranges, single-node database, host and application identities,
backup home/DR locations, recovery settings and cost limits. Validation does not
verify provider permissions, resource availability or recovery readiness.
Use [provisioning review](provisioning-review.md) for the full input and forecast
requirements; partial YAML fragments in the reference are not complete manifests.

Keep the state directory, review/approval files and provider evidence private.
Retain the Ed25519 controller signing key separately and load it into an
explicitly selected SSH agent. Provisioning enrolls that exact key; later
maintenance requires it. A public-key file alone cannot recover signing access.
CtrlDB does not export or persist the private key for you.

## Follow the single-node workflow

1. **Inspect, plan and approve.** Follow the
    [deployment review](commands.md#review-a-deployment-plan) workflow with fresh
    resource discovery and explicit compute, storage, network and recovery cost
    forecasts. Inspect the saved plan and exact recurring charges before consent.
    A saved approval does not extend discovery or price validity.
2. **Apply once.** Use [apply](commands.md#apply-an-approved-deployment) with its
    complete approved inputs, private state directory, reviewed host artifacts,
    public-key file and agent socket. Keep the signing agent available. If an
    effect or release is uncertain, preserve all records and follow the
    [incident procedure](incident-recovery.md); do not rerun apply.
3. **Verify the private application path.** Use the declared application identity
    and [TLS connection procedure](application-access.md). Verify read/write access
    and denial of administrative access using synthetic data. Do not print a URI,
    password or secret payload into shell history or acceptance logs.
4. **Observe scheduled backup and DR.** Wait for a scheduled backup after the CLI
    exits, then verify independent DR copy and current heartbeat through
    [deployment verification](commands.md#verify-a-completed-deployment).
    Its alert check confirms policy configuration; it does not deliver a test
    notification. Retain separate evidence for actual alert delivery.
5. **Rehearse isolated recovery.** Follow
    [restore review and rehearsal](commands.md#rehearse-a-restore) for base and
    PITR recovery, verify synthetic canaries and retain the successful recovery
    records. Keep targets isolated from the application and protected source data.
6. **Review and restart the original VM.** Use
    [inspection and maintenance consent](commands.md#original-vm-inspection-and-maintenance-consent).
    Inspection certificate issuance has separate consent. Restart approval binds
    downtime, PITR gap, recovery and cost evidence. `provision vm-restart` requires
    PITR enabled, the enrolled controller key, exact forecast files and an explicit
    recovery-byte limit. It checks recovery before verified ownership release.
    Only the first maintenance operation is supported; completed-journal rollover
    and stop-only/start-only execution are unavailable.
7. **Clean up disposable resources.** Follow
    [teardown review](commands.md#delete-a-disposable-deployment), inspect retained
    recovery/audit objects and charges, then verify exact resource absence and
    reconcile the ledger. An interrupted operation needs investigation rather
    than a new teardown approval or deletion by name.

## What this does not establish

Local tests and a signed development bundle do not establish live acceptance.
Version 0.1.1 is verified against the workflow above, its signed release files
and its cost reconciliation. It does not include, and was not accepted for,
application credential rotation or renewal (only its review and approval steps
exist), adoption of existing deployments, alert delivery or a rehearsed
incident procedure. The restart workflow's temporary OS Login certificate
renewal does not provide application database credential rotation.
