# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read-only, bounded inventory of one environment's managed alert policies."""
import json
import re
import sys

ENVIRONMENT = re.compile(r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def observe(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_messages as m
    from apitools.base.py import encoding

    if not ENVIRONMENT.match(target["environment"]):
        raise ValueError("invalid environment")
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
    result = dict(target, schema="MonitoringPoliciesV1", policies=[])
    # The filter only narrows the listing; the caller still checks every label.
    selector = 'user_labels.managed_by = "ctrldb" AND user_labels.environment = "%s"' % target["environment"]
    with CredentialProvidersManager():
        client = apis.GetClientInstance("monitoring", "v3", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        token = None
        seen_tokens = set()
        for _ in range(20):
            request = m.MonitoringProjectsAlertPoliciesListRequest(name="projects/" + target["project"], filter=selector, pageSize=100, pageToken=token)
            raw = json.loads(encoding.MessageToJson(client.projects_alertPolicies.List(request)))
            if set(raw) - {"alertPolicies", "nextPageToken", "totalSize"}:
                raise ValueError("unexpected inventory")
            for item in raw.get("alertPolicies", []):
                parts = item.get("name", "").split("/")
                if len(parts) != 4 or parts[0] != "projects" or parts[1] not in (target["project"], target["projectNumber"]) or parts[2] != "alertPolicies":
                    raise ValueError("foreign policy")
                projected = {k: item[k] for k in ("name", "displayName", "userLabels", "enabled", "combiner", "conditions", "notificationChannels", "alertStrategy") if k in item}
                result["policies"].append(projected)
                if len(result["policies"]) > 200:
                    raise ValueError("inventory size limit")
            token = raw.get("nextPageToken")
            if not token:
                break
            if not isinstance(token, str) or len(token) > 4096 or token in seen_tokens:
                raise ValueError("invalid pagination")
            seen_tokens.add(token)
        else:
            raise ValueError("inventory page limit")
    result["policies"].sort(key=lambda x: x["name"])
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"))
    if len(encoded) > 2 << 20:
        raise ValueError("inventory output limit")
    return encoded


def main():
    try:
        root, text = sys.argv[1:]
        print(observe(root, json.loads(text)))
    except Exception:
        sys.stderr.write("alert policy inventory unavailable\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
