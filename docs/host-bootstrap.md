# Host bootstrap verification

The controller validates the installer executable hash and signed release
archive locally before requesting login credentials. Installation validates
those exact bytes again before recording intent or opening an SSH session.
The executable hash and release key require independent trusted provenance.

Installation requires an approved original VM, a pinned host key, scoped
credentials, and continuous environment ownership. Artifact verification alone
does not authorize installation or enable CLI apply.

## Existing stack refusal

After verifying the archive and request, the installer refuses any existing
stack entry. It emits canonical `BootstrapRefusalV1` JSON and exits nonzero.
The response includes `reason: existing-stack`, the operation, stack, release
digest, recording time, and original expiry. It creates no new installation
intent or result and does not replace the existing stack.

The transport returns this report separately from an installation receipt and
still returns an error. Missing output, an SSH failure, malformed JSON, or a
report for another request is not proof of refusal. A refusal does not prove
that an earlier installation succeeded or authorize another attempt.
Older installers without this report remain a failed or ambiguous attempt to
the transport; they cannot pass the new live replay acceptance check.

## Disposable live acceptance

The opt-in installer test must first complete installation and independently
verify its files, modes, activation link, and original operation records.
Only then does it deliberately submit the same request once more. It requires
a scoped existing-stack refusal and an unchanged independent snapshot after
that request. It never replays an ambiguous first attempt.

Local tests and signature checks are not live Linux or GCP acceptance. Until
the disposable scenario has run successfully, installer and replay acceptance
remain unverified. The full production workflow also requires enrollment,
database readiness, terminal records, and verified resource cleanup.
