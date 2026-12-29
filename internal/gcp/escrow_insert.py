# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Fixed escrow writer role, empty secret or direct secret grant; no retries."""
import json
import sys


def insert(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding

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
    kind = target["kind"]
    if kind == "escrow-writer":
        from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_messages as m
        service = "iam"
        properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
        body = encoding.JsonToMessage(m.CreateRoleRequest, json.dumps(target["body"]))
        request = m.IamProjectsRolesCreateRequest(parent="projects/" + target["project"], createRoleRequest=body)
    elif kind.endswith("-binding"):
        from googlecloudsdk.generated_clients.apis.secretmanager.v1 import secretmanager_v1_messages as m
        service = "secretmanager"
        properties.VALUES.api_endpoint_overrides.secrets.Set("https://secretmanager.googleapis.com/")
        policy = encoding.JsonToMessage(m.Policy, json.dumps(target["body"]))
        body = m.SetIamPolicyRequest(policy=policy, updateMask="bindings,etag")
        request = m.SecretmanagerProjectsSecretsSetIamPolicyRequest(resource=target["secret"], setIamPolicyRequest=body)
    else:
        from googlecloudsdk.generated_clients.apis.secretmanager.v1 import secretmanager_v1_messages as m
        service = "secretmanager"
        properties.VALUES.api_endpoint_overrides.secrets.Set("https://secretmanager.googleapis.com/")
        secret = encoding.JsonToMessage(m.Secret, json.dumps(target["body"]["secret"]))
        request = m.SecretmanagerProjectsSecretsCreateRequest(parent="projects/" + target["project"], secretId=target["body"]["secretId"], secret=secret)
    with CredentialProvidersManager():
        client = apis.GetClientInstance(service, "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        if kind == "escrow-writer":
            result = client.projects_roles.Create(request)
        elif kind.endswith("-binding"):
            result = client.projects_secrets.SetIamPolicy(request)
        else:
            result = client.projects_secrets.Create(request)
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(insert(root, json.loads(text)))
    except Exception:
        sys.stderr.write("escrow resource mutation outcome unknown; preserve records and investigate\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
