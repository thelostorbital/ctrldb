# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""One numeric-ID Compute VM STOP or START; caller owns admission and custody."""
import json
import sys


def change(root, target):
    if target["action"] not in ("stop", "start"):
        raise ValueError("unsupported action")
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
    with CredentialProvidersManager():
        client = apis.GetClientInstance("compute", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        if target["action"] == "stop":
            request = m.ComputeInstancesStopRequest(
                project=target["project"], zone=target["zone"],
                instance=target["instanceId"], requestId=target["requestId"],
            )
            result = client.instances.Stop(request)
        else:
            request = m.ComputeInstancesStartRequest(
                project=target["project"], zone=target["zone"],
                instance=target["instanceId"], requestId=target["requestId"],
            )
            result = client.instances.Start(request)
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(change(root, json.loads(text)))
    except Exception:
        sys.stderr.write("numeric VM power change outcome unknown; investigate before retrying\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
