# Initialization failure diagnostics

If native initialization fails while the original controller stream is still
usable, the runner sends one best-effort `initialization-failed` report. It
contains only the schema, original claim digest, and a fixed stage name. It
never contains database, provider, command, or filesystem error text.

The controller validates the claim and canonical report, then exclusively writes
`host-admission-<operation-id>.initialization-failed.json` in the operation state
directory. A valid report queued immediately before disconnect is also preserved
through the bounded failure-recording path. The report remains a failure: it
cannot mark initialization or protection successful, authorize another command,
reconnect, release the claim, or make the failed operation resumable.

Preserve this file with the other operation records before disposable cleanup.
The stage identifies the operation that returned an error, such as
`image-prepare`, `mongo-ready`, `root-user-job`, or `pbm-heartbeat`; it does not
establish the underlying cause. Missing evidence does not prove the host reached
any stage. A broken stream, canceled channel, killed runner, or failed local
record write can prevent delivery. Continue investigating transport failures
when no report was preserved.

The report rejects foreign claims, unknown stages, signatures, additional fields,
duplicate fields, and noncanonical encodings. It is accepted only before a
successful initialization milestone. Failure evidence can be recorded after
ownership has been lost because recording it grants no mutation authority.
