# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""One numeric-ID Compute disk resize; caller owns approval and custody.

Never fall back to a name if the provider rejects the numeric selector. Offline
SDK tests establish request serialization only, not provider support.
"""
import json
import sys


def resize(root, target):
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
    request = m.ComputeDisksResizeRequest(
        project=target["project"], zone=target["zone"],
        disk=target["diskId"], requestId=target["requestId"],
        disksResizeRequest=m.DisksResizeRequest(sizeGb=target["newSizeGiB"]),
    )
    with CredentialProvidersManager():
        client = apis.GetClientInstance("compute", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        result = client.disks.Resize(request)
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(resize(root, json.loads(text)))
    except Exception:
        sys.stderr.write("disk resize outcome unknown; preserve intent and investigate; do not retry\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
