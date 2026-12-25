# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read-only: CtrlDB metric descriptors and the newest heartbeat of one VM."""
import datetime
import json
import re
import sys

PREFIX = "custom.googleapis.com/ctrldb/"
VM = re.compile(r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?:[1-9][0-9]{0,19}$")


def observe(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_messages as m
    from apitools.base.py import encoding

    if not VM.match(target["vm"]):
        raise ValueError("invalid vm label")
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
    project = "projects/" + target["project"]
    result = dict(target, schema="MonitoringPublishedV1", descriptors=[], heartbeat=None)
    with CredentialProvidersManager():
        client = apis.GetClientInstance("monitoring", "v3", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        token, seen = None, set()
        for _ in range(5):
            request = m.MonitoringProjectsMetricDescriptorsListRequest(name=project, filter='metric.type = starts_with("%s")' % PREFIX, pageSize=100, pageToken=token)
            raw = json.loads(encoding.MessageToJson(client.projects_metricDescriptors.List(request)))
            if set(raw) - {"metricDescriptors", "nextPageToken"}:
                raise ValueError("unexpected descriptor listing")
            for item in raw.get("metricDescriptors", []):
                kind = item.get("type", "")
                if not kind.startswith(PREFIX) or item.get("name") not in (project + "/metricDescriptors/" + kind, "projects/" + target["projectNumber"] + "/metricDescriptors/" + kind):
                    raise ValueError("foreign descriptor")
                labels = sorted((dict(key=x.get("key"), valueType=x.get("valueType", "STRING")) for x in item.get("labels", [])), key=lambda x: x["key"])
                result["descriptors"].append(dict(type=kind, metricKind=item.get("metricKind"), valueType=item.get("valueType"), labels=labels))
                if len(result["descriptors"]) > 50:
                    raise ValueError("descriptor limit")
            token = raw.get("nextPageToken")
            if not token:
                break
            if not isinstance(token, str) or len(token) > 4096 or token in seen:
                raise ValueError("invalid pagination")
            seen.add(token)
        else:
            raise ValueError("descriptor page limit")
        if any(d["type"] == PREFIX + "heartbeat" for d in result["descriptors"]):
            now = datetime.datetime.now(datetime.timezone.utc)
            request = m.MonitoringProjectsTimeSeriesListRequest(
                name=project,
                filter='metric.type = "%sheartbeat" AND metric.labels.vm = "%s"' % (PREFIX, target["vm"]),
                interval_startTime=(now - datetime.timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                interval_endTime=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                view=m.MonitoringProjectsTimeSeriesListRequest.ViewValueValuesEnum.FULL,
                pageSize=10)
            raw = json.loads(encoding.MessageToJson(client.projects_timeSeries.List(request)))
            series = raw.get("timeSeries", [])
            if len(series) > 1 or raw.get("nextPageToken"):
                raise ValueError("ambiguous heartbeat")
            ends = [p["interval"]["endTime"] for s in series for p in s.get("points", [])]
            result["heartbeat"] = max(ends) if ends else None
    result["descriptors"].sort(key=lambda x: x["type"])
    return json.dumps(result, sort_keys=True, separators=(",", ":"))


def main():
    try:
        root, text = sys.argv[1:]
        print(observe(root, json.loads(text)))
    except Exception:
        sys.stderr.write("monitoring publication unavailable\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
