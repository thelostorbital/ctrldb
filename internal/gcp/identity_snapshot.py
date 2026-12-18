# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
import json, sys
try:
    root, text = sys.argv[1:]
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import config, properties
    from googlecloudsdk.core.credentials import store
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v1 import cloudresourcemanager_v1_messages as m
    target = json.loads(text)
    # Do not hide a configured alternate identity before checking it.
    for prop in (properties.VALUES.auth.impersonate_service_account,
                 properties.VALUES.auth.credential_file_override,
                 properties.VALUES.auth.access_token_file,
                 properties.VALUES.auth.authorization_token_file):
        if prop.Get():
            raise ValueError("alternate identity configured")
    if properties.VALUES.core.universe_domain.Get() != "googleapis.com":
        raise ValueError("unsupported universe")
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
    properties.VALUES.api_endpoint_overrides.cloudresourcemanager.Set("https://cloudresourcemanager.googleapis.com/")
    with CredentialProvidersManager():
        accounts = [a for a in store.AllAccountsWithUniverseDomains() if a.account == target["account"]]
        if len(accounts) != 1 or accounts[0].universe_domain != "googleapis.com":
            raise ValueError("account unavailable")
        client = apis.GetClientInstance("cloudresourcemanager", "v1", http_timeout_sec=30, skip_activation_prompt=True)
        client.num_retries = 0
        response = client.projects.Get(m.CloudresourcemanagerProjectsGetRequest(projectId=target["project"]))
        from apitools.base.py import encoding
        raw = json.loads(encoding.MessageToJson(response))
        identity = {
            "version": {"Google Cloud SDK": config.CLOUD_SDK_VERSION},
            "accounts": [{"account": accounts[0].account}],
            "configuration": {"core": {"account": properties.VALUES.core.account.Get(), "project": properties.VALUES.core.project.Get()}, "auth": {"impersonate_service_account": properties.VALUES.auth.impersonate_service_account.Get() or ""}},
            "project": {key: raw[key] for key in ("projectId", "projectNumber", "lifecycleState")}
        }
        if "guard" in target:
            guard = target["guard"]
            if str(raw["projectNumber"]) != guard["projectNumber"]:
                raise ValueError("guard project mismatch")
            from googlecloudsdk.generated_clients.apis.iam.v2 import iam_v2_messages as im
            properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
            iam = apis.GetClientInstance("iam", "v2", http_timeout_sec=30, skip_activation_prompt=True)
            iam.num_retries = 0
            name = "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + guard["projectNumber"] + "/denypolicies/" + guard["policyId"]
            policy = iam.policies.Get(im.IamPoliciesGetRequest(name=name))
            print(json.dumps({"identity": identity, "guard": json.loads(encoding.MessageToJson(policy))}))
        else:
            print(json.dumps(identity))
except Exception:
    sys.stderr.write("SDK identity snapshot failed; no evidence available\n")
    sys.exit(1)
