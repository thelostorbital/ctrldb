# Host disk identity evidence

Before dispatching a host operation, the controller must verify that the
reviewed VM still has its original boot and data disks attached.
`ReadClient.ObserveHostDisks` provides that read-only check.

The caller supplies the account, project, zone, original numeric IDs,
creation
times, names, and guest device names from reviewed creation or adoption
evidence.
The observer reads the VM and both disks twice using numeric IDs. It
requires:

- A running VM and two ready zonal persistent disks.
- Exact original identities and creation times in the selected project and
  zone.
- One boot disk and one data disk, attached read-write through SCSI, with
  automatic
  deletion disabled.
- Matching guest device names and exclusive reverse disk-to-VM references.
- Unchanged observations across both passes, within a maximum one-minute
  window.

Missing fields, ambiguous JSON, unexpected attachments, provider errors,
expiry,
clock regression, or identity drift produce no usable binding. Numeric-ID
reads
never fall back to names. `MatchesHost` checks the request target and both
the
observation and request deadlines.

## Limits

Independent provider reads are not atomic and do not prevent an external
actor
from changing an attachment afterward. The observation does not establish
creation custody, mutation approval, permissions, continuous environment
ownership, or guest filesystem identity. Those checks remain required at
host
admission and dispatch. This adapter does not enable CLI apply or disk
deletion.

## Optional live verification

`TestLiveHostDiskBinding` is skipped unless `CTRLDB_LIVE_HOST_DISK_TARGET`
names a private JSON file encoding `HostDiskTarget`. When it runs, set
`CTRLDB_TEST_GOOGLE_ADC` to the absolute path of the ADC file the official
clients read through, and `CTRLDB_VERIFY_SDK_PATH` to the explicit gcloud
executable the read client still requires. Supply independently discovered
original identities and an explicitly selected account and project. Never
commit this target file or include credentials.

The probe repeats the production read path, then verifies that a
contradictory
disk ID is refused. It neither adopts nor modifies the selected
infrastructure.
Passing this probe verifies provider reads only; it does not verify
provisioning,
host execution, or cleanup.
