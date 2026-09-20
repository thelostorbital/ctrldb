# Backup protection evidence

`ReadClient.ObservePBMProtection` collects read-only provider evidence for one
exact host request. The caller supplies the reviewed manifest, original bucket
and deny-policy identities, writer identity, and original VM/disk identities.
Matching names alone are not creation or adoption evidence.

The observer checks protected home and DR storage and evaluates the derived
permission matrix between matching configuration reads. It then checks the
original host service account and disk attachments. The combined result binds
the complete host request, manifest and PBM storage configuration. Its validity
ends at the earliest source expiry or the original outer request deadline.
A changed scope, failed read, unknown permission decision, cancellation, clock
regression or expired evidence returns no usable protection observation.

The provider adapters also render and compare the requested Storage Transfer
job, Cloud Scheduler job, narrow run role and delegation policy. Configuration
comparison checks the original provider identifiers and revisions. Rendering
these documents does not create or enable jobs or grant permissions.

## What these checks do not establish

Policy evaluation is not a live storage-access probe. These observations do not
prove token issuance, log delivery, successful copying, backup continuity,
restorability or recovery time. They do not authorize host commands or provider
mutations. Production dispatch still needs approved operation admission,
current permissions and continuous environment ownership.

The shipped workflow must separately demonstrate base backups, PITR, independent
DR copying, delivered failure alerts and isolated restoration with synthetic
data. Local provider fixtures and these configuration checks cannot satisfy
that live acceptance requirement.
