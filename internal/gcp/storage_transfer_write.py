# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""One DR copy mutation: the transfer identity's etag-conditioned delegation
policy, or the transfer job. No retries; any failure is an unknown outcome."""
import json
import re
import sys

JOB = re.compile(r"^transferJobs/ctrldb-[a-z0-9-]{1,90}$")
UNIQUE = re.compile(r"^[0-9]{10,30}$")
AGENT = re.compile(r"^serviceAccount:project-[0-9]{1,20}@storage-transfer-service\.iam\.gserviceaccount\.com$")


def mutate(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding

    kind, body = target["kind"], target["body"]
    if kind == "delegation":
        bindings = body["policy"].get("bindings", [])
        if not UNIQUE.match(target["name"]) or len(bindings) != 1 or bindings[0].get("role") != "roles/iam.serviceAccountTokenCreator" or len(bindings[0].get("members", [])) != 1 or not AGENT.match(bindings[0]["members"][0]) or "condition" in bindings[0] or not body["policy"].get("etag"):
            raise ValueError("unreviewed delegation")
    elif kind == "job":
        if not JOB.match(body.get("name", "")) or body.get("status") != "ENABLED" or body["transferSpec"]["transferOptions"].get("deleteObjectsFromSourceAfterTransfer"):
            raise ValueError("unreviewed job")
    else:
        raise ValueError("unsupported mutation")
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
    properties.VALUES.api_endpoint_overrides.transfer.Set("https://storagetransfer.googleapis.com/")
    properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
    with CredentialProvidersManager():
        if kind == "delegation":
            from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_messages as m
            client = apis.GetClientInstance("iam", "v1", http_timeout_sec=20, skip_activation_prompt=True)
            client.num_retries = 0
            policy = encoding.JsonToMessage(m.Policy, json.dumps(body["policy"]))
            request = m.IamProjectsServiceAccountsSetIamPolicyRequest(resource="projects/" + target["project"] + "/serviceAccounts/" + target["name"], setIamPolicyRequest=m.SetIamPolicyRequest(policy=policy))
            result = client.projects_serviceAccounts.SetIamPolicy(request)
        else:
            from googlecloudsdk.generated_clients.apis.storagetransfer.v1 import storagetransfer_v1_messages as m
            client = apis.GetClientInstance("storagetransfer", "v1", http_timeout_sec=20, skip_activation_prompt=True)
            client.num_retries = 0
            result = client.transferJobs.Create(encoding.JsonToMessage(m.TransferJob, json.dumps(body)))
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(mutate(root, json.loads(text)))
    except Exception:
        sys.stderr.write("storage transfer mutation outcome unknown; preserve records and investigate\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
