# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""One batch enable of reviewed missing services; no retries."""
import json
import re
import sys

SERVICE = re.compile(r"^[a-z][a-z0-9-]{0,62}\.googleapis\.com$")


def enable(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.serviceusage.v1 import serviceusage_v1_messages as m
    from apitools.base.py import encoding

    services = target["services"]
    if not 1 <= len(services) <= 20 or len(set(services)) != len(services) or not all(SERVICE.match(s) for s in services):
        raise ValueError("invalid service list")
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
    properties.VALUES.api_endpoint_overrides.serviceusage.Set("https://serviceusage.googleapis.com/")
    request = m.ServiceusageServicesBatchEnableRequest(parent="projects/" + target["projectNumber"], batchEnableServicesRequest=m.BatchEnableServicesRequest(serviceIds=list(services)))
    with CredentialProvidersManager():
        client = apis.GetClientInstance("serviceusage", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        result = client.services.BatchEnable(request)
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(enable(root, json.loads(text)))
    except Exception:
        sys.stderr.write("service enable outcome unknown; preserve records and investigate\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
