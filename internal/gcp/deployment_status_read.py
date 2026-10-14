# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read one original VM and its latest bounded health metrics; never mutate."""
import datetime
import json
import math
import re
import sys

PREFIX = "custom.googleapis.com/ctrldb/"
METRICS = ("check_status", "age_seconds", "filesystem_used_percent", "memory_used_percent",
           "tls_days_remaining", "automation_last_exit", "automation_heartbeat", "backup_last_exit")
CPU = "compute.googleapis.com/instance/cpu/utilization"
NAME = re.compile(r"^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DECIMAL = re.compile(r"^[1-9][0-9]{0,19}$")
STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$")


def timestamp(value):
    match = STAMP.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError("invalid timestamp")
    seconds = int(datetime.datetime.fromisoformat(match[1]).replace(tzinfo=datetime.timezone.utc).timestamp())
    return seconds * 1000000000 + int((match[2] or "").ljust(9, "0"))


def validate(target):
    keys = {"account", "project", "projectNumber", "instance", "instanceId", "zone", "at"}
    if not isinstance(target, dict) or set(target) != keys or not all(isinstance(v, str) for v in target.values()):
        raise ValueError("invalid status target")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+%-]*@[A-Za-z0-9.-]+", target["account"]):
        raise ValueError("invalid account")
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", target["project"]) or not NAME.fullmatch(target["instance"]):
        raise ValueError("invalid project or instance")
    if not DECIMAL.fullmatch(target["projectNumber"]) or not DECIMAL.fullmatch(target["instanceId"]) or not re.fullmatch(r"[a-z][a-z0-9-]+-[a-z]", target["zone"]):
        raise ValueError("invalid numeric identity or zone")
    timestamp(target["at"])


def metric_key(metric, labels):
    choices = {
        PREFIX + "check_status": ("check", {"mongodb_primary", "pbm_agent", "pbm_storage", "pitr_running"}),
        PREFIX + "age_seconds": ("check", {"backup", "backup_run", "pitr_lag"}),
        PREFIX + "filesystem_used_percent": ("mount", {"root", "data"}),
        PREFIX + "automation_last_exit": ("unit", {"ctrldb-health.service", "ctrldb-backup.service"}),
        PREFIX + "automation_heartbeat": ("unit", {"ctrldb-health.service", "ctrldb-backup.service"}),
    }
    if not isinstance(labels, dict):
        raise ValueError("invalid labels")
    if metric in choices:
        label, values = choices[metric]
        if set(labels) != {label} or labels[label] not in values:
            raise ValueError("unknown metric labels")
        return metric + "/" + labels[label]
    if metric == CPU:
        if set(labels) != {"instance_name"} or not isinstance(labels["instance_name"], str) or not NAME.fullmatch(labels["instance_name"]):
            raise ValueError("invalid CPU instance label")
        return metric
    if metric not in (PREFIX + "memory_used_percent", PREFIX + "tls_days_remaining", PREFIX + "backup_last_exit") or labels:
        raise ValueError("unknown metric")
    return metric


def project_series(raw, metric, target, newest, start, end):
    if set(raw) - {"timeSeries", "nextPageToken", "executionErrors"} or raw.get("executionErrors"):
        raise ValueError("partial or unknown time-series response")
    for series in raw.get("timeSeries", []):
        if series.get("metricKind") != "GAUGE" or series.get("valueType") != "DOUBLE" or set(series) - {"metric", "resource", "metricKind", "valueType", "points", "unit", "metadata"}:
            raise ValueError("unexpected series shape")
        expected = dict(type="gce_instance", labels=dict(project_id=target["project"], instance_id=target["instanceId"], zone=target["zone"]))
        resource = series.get("resource")
        if resource != expected:
            raise ValueError("foreign resource")
        definition = series.get("metric", {})
        if definition.get("type") != metric or set(definition) - {"type", "labels"}:
            raise ValueError("foreign metric")
        labels = definition.get("labels", {})
        key = metric_key(metric, labels)
        if metric == CPU and labels["instance_name"] != target["instance"]:
            raise ValueError("foreign CPU instance")
        points = series.get("points", [])
        if not isinstance(points, list) or len(points) > 1000:
            raise ValueError("point limit")
        for point in points:
            if set(point) != {"interval", "value"} or set(point["interval"]) - {"startTime", "endTime"} or set(point["value"]) != {"doubleValue"}:
                raise ValueError("unexpected point")
            at = point["interval"].get("endTime")
            when = timestamp(at)
            value = point["value"]["doubleValue"]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not start <= when <= end:
                raise ValueError("invalid metric value or time")
            candidate = dict(metric=metric, labels=labels, observedAt=at, value=value)
            old = newest.get(key)
            if old and timestamp(old["observedAt"]) == when and old["value"] != value:
                raise ValueError("conflicting latest points")
            if not old or timestamp(old["observedAt"]) < when:
                newest[key] = candidate
            if len(newest) > 20:
                raise ValueError("series limit")


def observe(root, target):
    validate(target)
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_messages as m
    from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_messages as c
    from apitools.base.py import encoding, exceptions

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
    properties.VALUES.api_endpoint_overrides.compute.Set("https://compute.googleapis.com/compute/v1/")
    result = dict(target, schema="DeploymentHealthMetricsV1", vm=None, points=[])
    with CredentialProvidersManager():
        compute = apis.GetClientInstance("compute", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        compute.num_retries = 0

        def vm():
            try:
                raw = json.loads(encoding.MessageToJson(compute.instances.Get(c.ComputeInstancesGetRequest(project=target["project"], zone=target["zone"], instance=target["instance"]))))
            except exceptions.HttpNotFoundError:
                return dict(exists=False, id="", name="", zone="", createdAt="", state="")
            zone = "projects/%s/zones/%s" % (target["project"], target["zone"])
            if raw.get("zone") not in (zone, "https://www.googleapis.com/compute/v1/" + zone, "https://compute.googleapis.com/compute/v1/" + zone):
                raise ValueError("foreign VM zone")
            return dict(exists=True, id=raw.get("id"), name=raw.get("name"), zone=target["zone"], createdAt=raw.get("creationTimestamp"), state=raw.get("status"))

        result["vm"] = vm()
        if not result["vm"]["exists"] or result["vm"]["id"] != target["instanceId"] or result["vm"]["name"] != target["instance"]:
            return json.dumps(result, sort_keys=True, separators=(",", ":"))
        client = apis.GetClientInstance("monitoring", "v3", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        newest = {}
        end = timestamp(target["at"])
        for metric in tuple(PREFIX + name for name in METRICS) + (CPU,):
            hours = 36 if metric == PREFIX + "backup_last_exit" else 1
            start = end - hours * 3600 * 1000000000
            start_text = datetime.datetime.fromtimestamp(start // 1000000000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            token, seen = None, set()
            for _ in range(4):
                request = m.MonitoringProjectsTimeSeriesListRequest(
                    name="projects/" + target["project"],
                    filter='metric.type = "%s" AND resource.type = "gce_instance" AND resource.labels.project_id = "%s" AND resource.labels.instance_id = "%s" AND resource.labels.zone = "%s"' % (metric, target["project"], target["instanceId"], target["zone"]),
                    interval_startTime=start_text, interval_endTime=target["at"],
                    view=m.MonitoringProjectsTimeSeriesListRequest.ViewValueValuesEnum.FULL,
                    pageSize=1000, pageToken=token)
                raw = json.loads(encoding.MessageToJson(client.projects_timeSeries.List(request)))
                project_series(raw, metric, target, newest, start, end)
                token = raw.get("nextPageToken")
                if not token:
                    break
                if not isinstance(token, str) or len(token) > 4096 or token in seen:
                    raise ValueError("invalid pagination")
                seen.add(token)
            else:
                raise ValueError("page limit")
        if vm() != result["vm"]:
            raise ValueError("VM changed during observation")
        result["points"] = [newest[key] for key in sorted(newest)]
    return json.dumps(result, sort_keys=True, separators=(",", ":"))


if __name__ == "__main__":
    try:
        root, text = sys.argv[1:]
        print(observe(root, json.loads(text)))
    except Exception:
        sys.stderr.write("deployment health observation unavailable\n")
        sys.exit(1)
