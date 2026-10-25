# Host access mutation failure evidence

Host observer and metric-writer role creation and IAM binding writes each dispatch once. A failed SDK process still stops provisioning, preserves the original records, and leaves the mutation outcome unknown. It never authorizes replay or continuation.

The fixed SDK helper emits a `HostAccessMutationFailureV1` record on failure. The caller preserves it as the failed transport response, not as successful provider evidence. The record contains only a fixed phase, fixed error category, bounded HTTP status (zero when unavailable), and `outcome: unknown`. It excludes exception text, provider response bodies, request bodies, URLs, account identities, and credentials.

Phases distinguish input parsing, SDK imports, configuration, request construction, credential-context entry, client construction, dispatch, credential-context exit, and response serialization. A dispatch phase does not prove that the API received the request. An HTTP status does not establish resource absence. Even a failure after the API returned can leave a created role or changed policy.

Before another operation, reconcile the exact planned role or binding using independent metadata reads and the original plan and journal. Preserve partial responses and failed evidence. Never retry an ambiguous role creation or IAM write merely because its process failed or an observation timed out.
