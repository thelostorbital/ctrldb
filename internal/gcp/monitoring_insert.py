# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""One email channel, metric descriptor or alert policy creation; no retries."""
import json
import sys


def insert(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding
    from apitools.base.py import http_wrapper
    from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_messages as m

    kind = target["kind"]
    if kind not in ("alert-channel", "alert-policy", "metric-descriptor"):
        raise ValueError("unsupported monitoring kind")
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
    properties.VALUES.api_endpoint_overrides.monitoring.Set("https://monitoring.googleapis.com/")
    name = "projects/" + target["project"]
    if kind == "alert-channel":
        body = encoding.JsonToMessage(m.NotificationChannel, json.dumps(target["body"]))
        request = m.MonitoringProjectsNotificationChannelsCreateRequest(name=name, notificationChannel=body)
    elif kind == "metric-descriptor":
        # The descriptor is itself the request; its name field is the parent
        # path and is not sent in the body. Existing descriptors are updated by
        # the provider, so callers dispatch only after observing absence.
        if "name" in target["body"]:
            raise ValueError("descriptor name is derived")
        request = encoding.JsonToMessage(m.MetricDescriptor, json.dumps(target["body"]))
        request.name = name
    else:
        body = encoding.JsonToMessage(m.AlertPolicy, json.dumps(target["body"]))
        request = m.MonitoringProjectsAlertPoliciesCreateRequest(name=name, alertPolicy=body)
    with CredentialProvidersManager():
        client = apis.GetClientInstance("monitoring", "v3", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        if kind == "alert-channel":
            result = client.projects_notificationChannels.Create(request)
        elif kind == "metric-descriptor":
            # apitools would also send the parent path as the descriptor name;
            # the body is the reviewed descriptor exactly, as the REST API
            # documents, and the single request is sent without retries.
            service = client.projects_metricDescriptors
            config = service.GetMethodConfig("Create")
            http_request = service.PrepareHttpRequest(config, request)
            http_request.body = json.dumps(target["body"])
            response = http_wrapper.MakeRequest(client.http, http_request, retries=0)
            result = service.ProcessHttpResponse(config, response, request)
        else:
            result = client.projects_alertPolicies.Create(request)
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(insert(root, json.loads(text)))
    except Exception:
        sys.stderr.write("monitoring mutation outcome unknown; preserve records and investigate\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
