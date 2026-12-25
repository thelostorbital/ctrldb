# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Fixed host observer or metric-writer role creation, or its project binding; no retries."""
import json
import sys


def insert(root, target, progress):
    progress["phase"] = "sdk-import"
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding

    progress["phase"] = "configuration"
    properties.VALUES.core.account.Set(target["account"])
    properties.VALUES.core.project.Set(target["project"])
    properties.VALUES.core.disable_prompts.Set(True)
    properties.VALUES.core.disable_usage_reporting.Set(True)
    properties.VALUES.core.log_http.Set(False)
    properties.VALUES.core.log_http_redact_token.Set(True)
    properties.VALUES.core.verbosity.Set("error")
    properties.VALUES.core.trace_token.Set("")
    properties.VALUES.auth.impersonate_service_account.Set("")
    properties.VALUES.auth.credential_file_override.Set("")
    properties.VALUES.auth.access_token_file.Set("")
    properties.VALUES.auth.disable_credentials.Set(False)
    properties.VALUES.auth.disable_ssl_validation.Set(False)
    properties.VALUES.auth.authorization_token_file.Set("")
    properties.VALUES.billing.quota_project.Set(target["project"])
    progress["phase"] = "request-construction"
    role = target["kind"] in ("host-read-role", "host-metrics-role")
    if target["kind"] not in ("host-read-role", "host-metrics-role", "host-read-binding", "host-metrics-binding"):
        raise ValueError("unsupported host access kind")
    if role:
        from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_messages as m
        service = "iam"
        properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
        body = encoding.JsonToMessage(m.CreateRoleRequest, json.dumps(target["body"]))
        request = m.IamProjectsRolesCreateRequest(parent="projects/" + target["project"], createRoleRequest=body)
    else:
        from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v1 import cloudresourcemanager_v1_messages as m
        service = "cloudresourcemanager"
        properties.VALUES.api_endpoint_overrides.cloudresourcemanager.Set("https://cloudresourcemanager.googleapis.com/")
        body = m.SetIamPolicyRequest(policy=encoding.JsonToMessage(m.Policy, json.dumps(target["body"])), updateMask="bindings,etag,version")
        request = m.CloudresourcemanagerProjectsSetIamPolicyRequest(resource=target["project"], setIamPolicyRequest=body)
    progress["phase"] = "credential-context"
    with CredentialProvidersManager():
        progress["phase"] = "client-construction"
        client = apis.GetClientInstance(service, "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        progress["phase"] = "dispatch"
        if role:
            result = client.projects_roles.Create(request)
        else:
            result = client.projects.SetIamPolicy(request)
        progress["phase"] = "credential-context-exit"
    progress["phase"] = "response-serialization"
    return encoding.MessageToJson(result)


def failure_record(error, phase):
    # Never stringify exceptions: SDK messages can contain request bodies,
    # URLs or credentials. Only fixed categories and a bounded status escape.
    category, status = "unknown", 0
    module = sys.modules.get("apitools.base.py.exceptions")
    http_error = getattr(module, "HttpError", None)
    if isinstance(http_error, type) and isinstance(error, http_error):
        category = "http"
        try:
            code = error.status_code
            if type(code) is int and 100 <= code <= 599:
                status = code
        except Exception:
            pass
    elif isinstance(error, TimeoutError):
        category = "timeout"
    elif isinstance(error, OSError):
        category = "os-error"
    elif isinstance(error, (ValueError, TypeError, KeyError)):
        category = "invalid-data"
    return {"schema": "HostAccessMutationFailureV1", "phase": phase,
            "category": category, "httpStatus": status, "outcome": "unknown"}


def main():
    progress = {"phase": "input"}
    try:
        root, text = sys.argv[1:]
        print(insert(root, json.loads(text), progress))
    except Exception as error:
        # Nonzero exit remains authoritative. Stdout is preserved as failed
        # transport evidence by the caller, never accepted as a role/policy.
        print(json.dumps(failure_record(error, progress["phase"]), sort_keys=True, separators=(",", ":")))
        sys.stderr.write("host access mutation outcome unknown; preserve records and investigate\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
