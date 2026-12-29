# Inspect provider activity

This development command reads current activity for a disposable harness:

```sh
ctrldb test-harness activity --manifest disposable.yaml \
  --account operator@example.invalid --gcloud /absolute/path/to/gcloud --json
```

Use a complete disposable manifest with `spec.testIsolation`. The account,
project, region, zone, and wipe-job name come from explicit inputs. The command
preserves the global Google Cloud CLI account/project configuration and performs
no infrastructure mutations.

The reader first runs harness preflight, then checks pending Compute operations
in the global, selected regional, and selected zonal scopes. It also lists
executions of the configured wipe job. Lists must complete within bounded time
and output limits. A denied, interrupted, expired, or undecodable list response
produces an error without a successful observation. Unrecognized activity
entries cannot establish quiescence.

JSON output uses `BootstrapProviderActivityV1` and includes the observed scopes,
`observedAt`, `validUntil`, `quiescent`, and evidence hashes. Exit code zero means
the observation succeeded. Check `quiescent` separately: pending operations,
active executions, and executions without verified successful completion keep
it false. An unrelated pending Compute operation in the selected scope can also
keep it false. The command never stops or deletes that operation.

This is a time-limited observation of the listed scopes. It does not establish
database readiness, backup health, ownership, or approval to release a lock.
Preserve the output privately and use the operation recovery procedure when
activity or outcomes remain uncertain. A saved observation cannot authorize
cleanup, resume, or takeover.
