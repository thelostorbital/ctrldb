# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

import json, sys
try:
    root, text = sys.argv[1:]
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.cloudbilling.v1 import cloudbilling_v1_messages as m
    target = json.loads(text)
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
    properties.VALUES.api_endpoint_overrides.cloudbilling.Set("https://cloudbilling.googleapis.com/")
    with CredentialProvidersManager():
        client = apis.GetClientInstance("cloudbilling", "v1", http_timeout_sec=30, skip_activation_prompt=True)
        client.num_retries = 0
        # Closed latest-price USD query. Never enable APIs, request a historical
        # time range, filter SKUs, or retry a failed page behind the caller.
        response = client.services_skus.List(m.CloudbillingServicesSkusListRequest(
            parent=target["service"], currencyCode="USD", pageSize=5000,
            pageToken=target["pageToken"] or None))
        from apitools.base.py import encoding
        print(encoding.MessageToJson(response))
except Exception:
    sys.stderr.write("SDK pricing catalog read failed; no complete evidence available\n")
    sys.exit(1)
