# Host automation

Activation installs seven root-owned, create-only unit files beside the
original running engine, in the persistent unit directory. They run fixed
commands of the installed signed release; nothing is configurable on the host.

- `<stack>-boot.service` is the verified boot guard. It runs
  `ctrldb-agent boot-start` once per boot. The one agent invocation retains
  the automation gate and original host custody while it references and starts
  the stack engine through native systemd D-Bus
  (enabled for `multi-user.target`).
- `<stack>-health.timer` and `.service` run `ctrldb-agent publish-health` two
  minutes after boot and then every five minutes.
- `<stack>-backup.timer` and `.service` run `ctrldb-agent scheduled-backup`
  daily at the manifest's `spec.pbm.backup.schedule.time` (UTC) plus a random
  delay of up to `jitterMinutes`; a run missed while the VM was off runs at
  boot. The schedule is part of the signed boot configuration, so the host
  installs exactly the reviewed timer. Provisioning accepts only
  `timezone: UTC` and `jitterMinutes` from 0 to 60.

- `<stack>-application-grace.timer` and `.service` run `ctrldb-agent application-grace`
  three minutes after boot, then one minute after the preceding invocation ends
  (five-second timer accuracy, using systemd’s
  [monotonic timer directives](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html)).
  Each invocation is bounded to 90 seconds in the
  agent and 120 seconds by systemd. It consumes only a complete signed retirement
  schedule; without one it reports `not-scheduled`. Activation creates private,
  create-only connection-history and dispatch directories under
  `application-grace-work`, the service's only writable stack path. Partial
  installation or ambiguous retirement records are never repaired automatically.
  Controller scheduling admission and alert publication remain unfinished, so
  this timer does not yet make grace retirement a supported CLI operation.

The boot guard, health canary, scheduled backup, grace worker and controller
maintenance sessions share one host automation gate. An actor that finds the
gate held waits for it, polling every 250 ms, for up to 90 seconds (the
60-second PBM backup dispatch window plus 30 seconds) or until its own deadline,
then refuses. Timers can start in the same second: in live attempt 154 the
22:45 backup and the five-minute health run started together, and before this
wait the backup was refused while the canary held the gate for about three
seconds.

The engine unit itself is never enabled. If the boot guard's verification fails
— for example a changed configuration file, a different data disk, an expired
certificate or a replaced release — the database does not start. The health
publisher then cannot publish either, and the critical `vm_heartbeat` absence
alert opens. Investigate with `ctrldb-agent inspect-boot` and
`ctrldb-agent inspect-health`; do not start the engine by hand to work around a
failed guard. The guard also refuses held cloud ownership, an outstanding VM
maintenance fence, incomplete original activation, a changed systemd definition,
or an incomplete prior boot journal. It records each manager outcome before
continuing and requires MongoDB and PBM health before marking a boot complete.
A failed or ambiguous boot is left for manual investigation, without an automatic
retry or journal deletion.
Health publication, backup dispatch and application grace work require that
completed record on later boots, so a timer firing while the guard is still
starting cannot resume work.

## Health publication

Each run performs one bracketed observation: signed grant and files, original
VM and disks, MongoDB primary and PBM agent heartbeat, PBM storage configuration,
and the newest completed backup and indexed PITR chunk. It then writes one
`timeSeries.create` request as the VM's own service account, which holds only a
reviewed custom role with `monitoring.timeSeries.create`. Series (prefix
`custom.googleapis.com/ctrldb/`):

- `heartbeat{vm}` on the project's `global` resource;
- `check_status{check=mongodb_primary|pbm_agent|pbm_storage|pitr_running}`;
- `age_seconds{check=backup|pitr_lag}` — omitted when unknown, never shown as fresh;
- `age_seconds{check=backup_run}` — time since the newest scheduled backup run
  recorded its intent, or since activation before the first run. The 30-hour
  `backup_missed` alert uses this value because Cloud Monitoring cannot wait
  more than one day for missing data;
- `tls_days_remaining`;
- `filesystem_used_percent{mount=root|data}` and `memory_used_percent`, read
  directly by the publisher because no vendor monitoring agent is installed;
- `automation_heartbeat{unit=ctrldb-health.service}` and
  `automation_last_exit{unit=ctrldb-health.service}` (1 when protection status,
  the backup run records, space and memory usage, or the canary write below
  were unavailable).

Unknown values are published as failures. A failed or lost write is not retried;
the absence policies report the gap.

### Synthetic canary data

While the primary responds, each run also inserts one document into the
CtrlDB-owned `ctrldb_canary.ticks` collection, `{_id: "<UTC RFC 3339 second>",
at: <date>, v: 1}`, with majority journaled write concern, and reads it back.
Every backup and PITR window therefore contains synthetic data written at known
times, which an isolated restore verifies without reading the source host.
Applications must not use this namespace. The collection grows by about 288
small documents a day (roughly 10 MB a year); CtrlDB never updates or deletes
them.

## Scheduled base backups

The backup run creates `automation/backup-<YYYYMMDD>.intent.json` under the
stack directory before dispatch. That create-only record is the once-per-UTC-day
guard: a second run the same day, including a catch-up run after a reboot,
reports `already-attempted` and dispatches nothing. The run requires unchanged
signed files and an unchanged PBM storage configuration, refuses while PBM holds
any lock other than the current PITR worker, dispatches one full logical backup
and follows it to `completed`, `failed` or `stalled` (bounded to three hours).
Every outcome is recorded and published as `backup_last_exit` with
`automation_heartbeat{unit=ctrldb-backup.service}`. A failed or stalled backup is
never retried, cleaned up or replaced automatically.

## Alert installation

After activation, `provision apply` installs the alerts under the same
environment lock:

1. It creates the nine host gauge descriptors (the series above plus
    `backup_last_exit`), as the operator,
    because a policy cannot name a metric type that does not exist yet and
    `backup_last_exit` first appears only after the first nightly run. Matching
    existing descriptors are reused; a different existing descriptor stops the
    apply. The host account therefore never needs descriptor permissions.
2. It waits, reading only, up to 10 minutes until every descriptor is listed.
    It does not wait for the activated VM's own `heartbeat{vm=<name>:<id>}`,
    which only the installed health timer publishes; `ctrldb provision verify`
    observes it afterwards.
3. Each manifest email maps to exactly one enabled, configured email channel.
    A missing one is created; two candidates stop the apply. Existing channels
    are only referenced, never changed or test-sent.
4. Any existing `managed_by=ctrldb` policy for the environment stops the apply;
    policies are never adopted or replaced. The 15 reviewed policies for the
    original instance ID are created and read back. Disposable acceptance
    environments install the same policies under their own environment label
    (live acceptance runs under the maintainer's identity); teardown deletes
    them. Until fix 2026-12-12 rendering refused disposable environments, so no
    acceptance apply could pass this stage (live attempt 133).

Every mutation is separately admitted against current ownership, policy seeds
and the approved cost, records intent and the raw response, and is sent once
without retries. The Cloud Mobile app channel cannot be created through the API.
Without it, critical alerts go to email only, and the result records that gap.
Cloud Monitoring will start charging for alert conditions from 1 September 2027
at the earliest. The forecast does not price those charges, so installation
refuses from that date.

**Verification status:** unit, fixture, SDK-serialization and loopback tests
cover these paths. Native Linux execution, repeated reboot behaviour and
delivered alerts still need disposable live acceptance.
