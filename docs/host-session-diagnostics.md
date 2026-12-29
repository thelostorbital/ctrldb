# Host session failure diagnostics

A failed initialization or restore session preserves its original records and
claims. Do not resume a failed apply or replay a host command. Investigate the
recorded progress, provider trace and host receipts before planning a fresh
attempt.

An unsuccessful deployment host-session outcome includes optional diagnostic
fields within `Progress`. They contain fixed local stage names, never provider
errors, remote stderr, credentials or peer-controlled text:

- `AdmissionFailure`: the initial admission check that failed.
- `OwnershipFailure`: the ownership protocol stage that returned failure, such
  as `refresh-issue`, `refresh-proof`, `refresh-intent`, `refresh-record`,
  `refresh-canceled`, `host-frame` or `session-canceled`.
- `ObservationFailure`: the first failed authority observation after admission,
  such as `ownership-observation`, `provider-revalidation`, `provider-expiry`,
  `ownership-expiry` or `record-integrity`.
- `ProviderAdmissionFailure`: the admission collector's failure stage:
  `renewal-revalidation`, `renewal-deadline` (the refresh outlasted the
  snapshot it was renewing), `renewal-canceled` (the session failed or the
  operator cancelled while a refresh ran), `renewal-session-state` or
  `renewal-expiry`.
- `ProtectionObservationFailure`: the most recent unsuccessful storage
  observation, identified as `storage-request`, `storage-access`,
  `storage-identity`, `storage-disks`, `storage-binding` or
  `storage-observation`. A successful subsequent observation clears it; final
  session cancellation does not overwrite an earlier failed read.

Restore session results also report `AdmissionFailure`, `OwnershipFailure` and
`ObservationFailure`. Empty fields are omitted. Progress milestones retain their
existing meaning; diagnostics do not certify completion or authorize mutations.
A stage identifies where failure was detected, not necessarily its root cause.
In particular, cancellation can follow another failure, and an unsuccessful
storage observation may have been followed by another read still in flight.
The ordinary error message remains sanitized.

Admission evidence is normally renewed before its expiry. When verified evidence
already reaches the session's fixed deadline, further refreshes cannot extend
that deadline and the collector waits for cancellation or expiry. Consumption
still requires an unexpired snapshot, unchanged original records and fresh
continuous ownership. This scheduling rule does not extend consent, evidence
validity or the session lifetime.
