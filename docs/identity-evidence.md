# Identity evidence and cleanup limits

Service-account creation records retain the numeric ID returned by the create
request. If a later read finds a replacement at the same email address, the
operation stops and preserves the original ID. Discovery also checks that an
existing account has not changed between inventory and verification.

Role changes retain the exact revision returned by the provider. A subsequent
read must match that revision; a matching permission set with a different etag
is still a concurrent change. Failed identity steps retain known original
service-account creation evidence in the durable bootstrap result and remain
blocked for investigation.

The low-level rollback adapter selects service accounts by original numeric ID,
never by an email that could identify a replacement. It verifies absence through
successful complete inventories, allowing bounded observation of eventual
consistency without repeating deletion. Failed, malformed or canceled reads do
not establish cleanup.

Custom-role deletion sends the exact recorded etag through the official IAM Go
client. A
conflict or ambiguous response stops the operation without retry. The deletion
response, independent readback and inventory must agree. This establishes the
provider's deleted state; it does not prove physical removal of recovery
metadata. Such metadata may remain under provider-controlled retention.

These low-level checks do not establish session ownership or independently
authorize rollback. Original durable records, current permission checks,
continuous ownership, an approved plan and provider dependency checks must be
connected before exposing a live workflow. Live CLI apply remains disabled.
Do not infer deletion authority from a matching name, label or self-hash.
