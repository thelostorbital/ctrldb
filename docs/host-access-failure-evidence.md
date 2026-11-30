# Host access mutation failure evidence

Host observer and metric-writer role creation and IAM binding writes each dispatch once. A failed dispatch still stops provisioning, preserves the original records, and leaves the mutation outcome unknown. It never authorizes replay or continuation.

The official Go client write emits a `HostAccessMutationFailureV1` record on failure. The caller preserves it as the failed transport response, not as successful provider evidence. The record contains only its schema name, a fixed phase, fixed error category (`http`, `timeout`, `connection`, `credentials` or `unknown`), bounded HTTP status (zero when unavailable), and `outcome: unknown`. It excludes exception text, provider response bodies, request bodies, URLs, account identities, and credentials.

The phase is `credential-context` when the selected account or project could not be confirmed before dispatch, and `dispatch` otherwise. If the credentials file cannot be loaded at all, the write stops before dispatch without a record. A dispatch phase does not prove that the API received the request. An HTTP status does not establish resource absence. Even a failure after the API returned can leave a created role or changed policy.

Before another operation, reconcile the exact planned role or binding using independent metadata reads and the original plan and journal. Preserve partial responses and failed evidence. Never retry an ambiguous role creation or IAM write merely because its request failed or an observation timed out.
