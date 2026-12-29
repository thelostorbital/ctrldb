# CtrlDB

CtrlDB is a safety-first command-line tool for running self-managed MongoDB on
Google Cloud. It plans each change, shows the cost and downtime, waits for an
explicit approval, and stops when it cannot prove that the next step is safe.

> **Status: in active development. Not ready for production use.** There is no
> supported release yet, and commands and file formats may change.

## What works today

These results come from disposable test environments on Google Cloud, not from
production databases. Last updated 29 December 2026.

| Workflow | Tested on real infrastructure |
| --- | --- |
| Deploy a single-node MongoDB environment | Yes |
| Verify a deployment | Yes |
| Scheduled backups with point-in-time recovery | Yes |
| Restore a backup into an isolated environment | Yes |
| Restart the database VM | Partly. See below. |
| Grow the data disk | Not yet. Automated tests only. |
| Tear down an environment | Not yet completed by CtrlDB's own command. |
| Rotate application credentials | Not yet. Automated tests only. |

In the restart test, the database restarted and returned healthy, but CtrlDB
stopped before its own final checks completed.

## How it works

A change goes through the same steps each time:

1. **Review.** CtrlDB reads the current state from Google Cloud and writes a
    plan with its cost and effects.
2. **Approve.** You approve that exact plan by its digest. An approval expires.
3. **Apply.** CtrlDB takes a lock on the environment, checks again before each
    change, and records what it did.
4. **Verify.** It reads the result back from Google Cloud before it reports
    success.

If a check fails or a result is uncertain, CtrlDB stops and keeps its records
for investigation. It does not guess or repeat the change.

Google Cloud API calls use the official Go client libraries. The Google Cloud
CLI is still required for the secure tunnel to the database host.

## Current limits

- One MongoDB node per environment. High availability is not supported.
- A failed VM restart cannot be resumed by a command and needs manual recovery.
- Restores took about an hour in testing, even with little data.
- There is no interactive terminal interface yet.
- Default builds refuse to change live infrastructure.

## Documentation

- [Development quick start](docs/quick-start.md): the workflow and its limits
- [Command reference](docs/commands.md)
- [Building and installing](docs/distribution.md), including
  [Google Cloud access](docs/distribution.md#google-cloud-access)
- [Incident and recovery procedure](docs/incident-recovery.md)
- [Roadmap](ROADMAP.md)
- [Security policy](SECURITY.md)

## Development

CtrlDB requires Go 1.27.5 or later. The repository uses
[Qlty](https://docs.qlty.sh/) for formatting, linting, security scanning, and
maintainability checks.

```sh
export QLTY_TELEMETRY=off
qlty fmt --all
qlty check --all --no-fix --level=low --fail-level=low
go run ./internal/archcheck
go test ./...
```

## License

Licensed under the Apache License 2.0. CtrlDB is not affiliated with or
endorsed by MongoDB, Inc. MongoDB is a trademark of MongoDB, Inc.
