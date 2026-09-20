# Read-only permission checks

Use the explicit account and manifest to inspect the permissions needed by a
disposable harness:

```sh
ctrldb test-harness permissions \
  --manifest disposable.json --account operator@example.invalid \
  --gcloud /absolute/path/to/gcloud --initial-permissions --json
```

`--initial-permissions` verifies project-scoped permissions and reports the exact
resource checks that remain deferred until their targets exist. JSON output uses
permission-evidence v3. JSON is a sanitized display, not a canonical execution
artifact. A successful exit means that this initial evidence was
verified; it does not mean every resource permission is granted or apply is ready.
Without the flag, the command requires the complete v2 permission catalogue.

The same flag is available on `test-harness plan`, alongside its required pricing
and output arguments. It produces a v7 saved plan whose review retains every
deferred requirement. Execution still requires fresh step-specific evidence and
independent approval, state and ownership checks. Live apply remains disabled.

Checks use explicit account and project arguments and refresh credential, SDK and
API observations. Permission queries use Google's combined allow/deny result;
missing, inconsistent or unknown grants stop proof generation. See the
[Policy Troubleshooter v3 response reference](https://docs.cloud.google.com/policy-intelligence/docs/reference/policytroubleshooter/rest/v3/iam/troubleshoot).

These commands do not enable APIs, grant permissions, create resources or acquire
locks. Denied access, expired observations, a changed identity, cancellation or
malformed evidence produce a nonzero exit and no successful proof on stdout.
Evidence expires; saving or replaying it does not renew approval. Protect output
files because they contain resource and account identifiers.

The coordinator records a fresh, complete step proof with each durable claim.
Deferred requirements cannot appear in that complete proof. After permission
evaluation, it checks cancellation, resource-evidence expiry and current
ownership again before recording the claim. Dispatch uses the shortest applicable
evidence deadline. Maintaining the environment lock does not renew permission to
mutate resources or extend the reviewed approval.
