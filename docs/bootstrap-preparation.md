# Local bootstrap preparation

`test-harness prepare-apply`, `show-apply`, and `confirm-apply` work entirely
with local files. They do not construct a cloud client, consult credentials,
acquire a cloud lock, or execute a bootstrap. Live `apply` remains disabled.

## Permission review

Saved-plan review distinguishes three permission decisions:

- `allow`: the saved evidence contains the exact positive grant.
- `deferred`: the target-dependent check has not been completed.
- `requires-proof`: the requirement has no positive evidence in this review,
  including rollback permissions.

These are observations in the saved plan, not current execution authority.
The compiler supports planning-only permission evidence v3 in saved-plan v7:
verified project grants and deferred resource checks remain separate. Dispatch
requires fresh, complete evidence for the exact step; renewing that evidence
cannot extend the approved plan lifetime. The CLI still blocks live apply.

Complete permission evidence v2 uses saved-plan v6. Plans made with the old,
incorrect network-creation permission scope must be regenerated and reviewed;
network creation is checked on the project. Old hashes and approvals cannot be
carried over to the corrected plan. Schema relabeling is rejected.

## Local approval records

The two approval steps resolve an ordering constraint: `BootstrapEnvelopeV2`
contains the approval of the plan, so its final hash exists only after that
approval has been recorded. Confirmation of the resulting envelope is a
separate record and never changes the envelope.

1. Generate a plan with explicit read-only discovery and pricing inputs, then
    review it with `test-harness show-plan`. Copy its complete document SHA-256.
2. Approve that exact plan to create a local envelope:

    ```sh
    ctrldb test-harness prepare-apply \
      --plan reviewed-plan.json \
      --approve-plan <document-sha256> \
      --account <approving-human> --project <project> \
      --envelope-out prepared-envelope.json
    ```

3. Review the resources, IAM decisions, costs, irreversible retention lock,
    recovery limits, and all hashes in the prepared packet:

    ```sh
    ctrldb test-harness show-apply prepared-envelope.json
    ctrldb test-harness show-apply --json prepared-envelope.json
    ```

4. Record acknowledgement of the exact envelope hash:

    ```sh
    ctrldb test-harness confirm-apply \
      --envelope prepared-envelope.json \
      --approve-envelope <envelope-sha256> \
      --account <approving-human> --project <project> \
      --confirmation-out envelope-confirmation.json
    ```

Every argument above is required. A plan ID is not a document hash. The
account and project must match the canonical saved artifact. Preparation
generates one operation ID and seals the initial journal, plan approval, and
envelope; review and confirmation preserve those bytes.

Outputs are created exclusively with mode `0600` and synced. An existing file
or symlink is never overwritten. A failed write may leave a partial local file;
it cannot pass the strict canonical decoder and must not be used. Choose a
new output path after inspecting any failed output. Input hashes detect
corruption and bind records together; they are not digital signatures or proof
of cloud identity. Protect these local files using filesystem access controls.

The preparation and confirmation deadline is the earliest expiry of the plan,
observation, pricing, permission evidence, and plan approval. Equality is
expired. A backward or unavailable clock is rejected. Confirmation does not
refresh evidence, extend approval, or regenerate an envelope. Generate and
review a new plan when evidence expires. `show-apply` can still display an
expired envelope for inspection, with an explicit blocker.

The JSON review view is `WFTestPreparedPacketV1`; its nested packet retains
`WFTestApplyPacketV5` and includes the actual immutable envelope hash. It is a
presentation derived from the envelope, not a saved execution input. It
continues to report `approvalReady: false` while execution is blocked.

The detached `BootstrapConfirmationV1` uses schema
`ctrldb.ctrlboard.dev/bootstrap-confirmation/v1`. Its maximum size is 65,536
bytes. Canonical field order is `schema`, `project`, `environment`,
`operationId`, `planId`, `planDocumentSha256`, `envelopeSha256`, `confirmedBy`,
`confirmedAt`, `validUntil`, `recordSha256`. The last field is SHA-256 of the
compact JSON with that field empty. Parsing rejects duplicates, unknown fields,
noncanonical bytes, invalid fields, trailing data, and hash mismatches.
Validation additionally binds the unchanged envelope, operation, human, and
evidence deadline. This local record has no remote object name or provider
permission and is not accepted as a provider capability.

Live execution still requires its own entry point, independent credential and
state revalidation, durable confirmation admission, terminal documentation,
recovery and release integration, and a safe provider deletion design. A
valid local confirmation does not enable any of those capabilities. Automatic
wipe/teardown must remain blocked until the provider can enforce the observed
incarnation or a separately designed exclusivity mechanism prevents replacement.
The standalone wipe runtime also refuses every selected deletion before any
provider process, reporting mutation `not-occurred`. Zero-delete first-run
verification remains possible; this is not a functioning automatic cleanup
service and must not be relied on to remove expired resources.

The coordinator now rereads the remote bootstrap lineage before releasing its
held lock and again before calling terminal finalization. Claims must match the
sealed envelope, approval, execution identity, resource identities, and desired
state; owner, heartbeat, adoption, result, and journal references must agree.
The final read must identify the exact released-lock generation and release
result. Internally consistent hashes alone do not satisfy these checks.

Failed pre-release evidence or quiescence checks retain the held lock for
recovery. Failed post-release checks report release pending and do not call
finalization. This evidence gate is not a provider-quiescence implementation,
documentation renderer, final operation-record writer, or recovery entry point;
those production integrations remain required before live execution.
