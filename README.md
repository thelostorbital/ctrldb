# CtrlDB

CtrlDB is a safety-first terminal control plane for self-managed databases on
Google Cloud, starting with MongoDB.

The project is in early development and is not ready for production use.

See the [roadmap](ROADMAP.md) for the planned direction.

## Direction

CtrlDB is being designed to make routine database operations observable,
repeatable, and difficult to perform unsafely. The initial scope includes:

- discovering Google Cloud resources and database health;
- planning changes with cost, downtime, and rollback information;
- provisioning and resizing Compute Engine infrastructure;
- managing backups, recovery rehearsals, and operational automation; and
- granting time-bounded external access without exposing databases broadly.

The command-line interface will support both an interactive terminal UI and
scriptable, non-interactive commands.

The current CLI supports [manifest validation and read-only inventory](docs/commands.md),
harness planning, and [local preparation and envelope confirmation](docs/bootstrap-preparation.md).
Default builds refuse live mutations. Explicitly enabled development builds
include guarded provisioning, isolated recovery rehearsals and original VM
restart, with full live acceptance still pending. See the
[development quick start](docs/quick-start.md) for the workflow and limits, and
[local distribution builds](docs/distribution.md) for archives, checksums,
installation and [Google Cloud access](docs/distribution.md#google-cloud-access).
The [incident and recovery procedure](docs/incident-recovery.md) records the
manual investigation and isolated-backup recovery steps being prepared for
the first release; they have not passed live acceptance in this development build.

## Development

CtrlDB requires Go 1.27 or later. The repository uses
[Qlty](https://docs.qlty.sh/) as the common interface for formatting, linting,
security scanning, and maintainability checks.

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
