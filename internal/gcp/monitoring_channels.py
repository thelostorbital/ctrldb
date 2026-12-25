# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read-only, bounded channel inventory; no notifications or verification codes."""
import json
import sys


def observe(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_messages as m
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
    properties.VALUES.api_endpoint_overrides.monitoring.Set("https://monitoring.googleapis.com/")
    result = dict(target, schema="MonitoringChannelsV1", channels=[])
    with CredentialProvidersManager():
        client = apis.GetClientInstance("monitoring", "v3", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        token = None
        seen_tokens, seen_ids = set(), set()
        for _ in range(100):
            request = m.MonitoringProjectsNotificationChannelsListRequest(
                name="projects/" + target["project"], pageSize=100, pageToken=token)
            response = client.projects_notificationChannels.List(request)
            raw = json.loads(encoding.MessageToJson(response))
            if set(raw) - {"notificationChannels", "nextPageToken", "totalSize"}:
                raise ValueError("unexpected inventory")
            for item in raw.get("notificationChannels", []):
                parts = item.get("name", "").split("/")
                if len(parts) != 4 or parts[0] != "projects" or parts[1] not in (target["project"], target["projectNumber"]) or parts[2] != "notificationChannels":
                    raise ValueError("foreign channel")
                identity = parts[3]
                if not identity.isascii() or not identity.isdecimal() or int(identity) <= 0 or str(int(identity)) != identity or identity in seen_ids:
                    raise ValueError("ambiguous channel")
                seen_ids.add(identity)
                # Keep only config fields. Never emit unsupported channel labels,
                # descriptions, user metadata or creation/mutation identities.
                projected = {k: item[k] for k in ("name", "type", "enabled", "verificationStatus") if k in item}
                if item.get("type") == "email":
                    labels = item.get("labels", {})
                    if set(labels) != {"email_address"}:
                        raise ValueError("unknown email configuration")
                    projected["labels"] = labels
                result["channels"].append(projected)
                if len(result["channels"]) > 4000:
                    raise ValueError("inventory size limit")
            token = raw.get("nextPageToken")
            if not token:
                break
            if not isinstance(token, str) or len(token) > 4096 or token in seen_tokens:
                raise ValueError("invalid pagination")
            seen_tokens.add(token)
        else:
            raise ValueError("inventory page limit")
    result["channels"].sort(key=lambda x: x["name"].split("/")[-1])
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"))
    if len(encoded) > 2 << 20:
        raise ValueError("inventory output limit")
    return encoded


def main():
    try:
        root, text = sys.argv[1:]
        print(observe(root, json.loads(text)))
    except Exception:
        sys.stderr.write("notification channel inventory unavailable\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
