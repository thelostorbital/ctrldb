# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Fixed single-dispatch router/NAT insert; caller owns admission and durable intent."""
import json
import sys


def insert(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_messages as m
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
    properties.VALUES.api_endpoint_overrides.compute.Set("https://compute.googleapis.com/compute/v1/")
    # Bind the already-reviewed parent name to its separately proven original ID.
    # Never retry with the named parent if the numeric reference is rejected.
    payload = json.loads(json.dumps(target["body"]))
    payload["network"] = "projects/" + target["project"] + "/global/networks/" + target["networkId"]
    for index, subnet in enumerate(payload["nats"][0]["subnetworks"]):
        subnet["name"] = "projects/" + target["project"] + "/regions/" + target["region"] + "/subnetworks/" + target["subnetIds"][index]
    body = encoding.JsonToMessage(m.Router, json.dumps(payload))
    request = m.ComputeRoutersInsertRequest(
        project=target["project"], region=target["region"],
        requestId=target["requestId"], router=body,
    )
    with CredentialProvidersManager():
        client = apis.GetClientInstance("compute", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        result = client.routers.Insert(request)
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(insert(root, json.loads(text)))
    except Exception:
        sys.stderr.write("router/NAT insertion outcome unknown; investigate before retrying\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
