# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline monitoring create serialization against the installed SDK; no credentials or network."""
import contextlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = sys.argv.pop(1)
sys.path[:0] = [ROOT + "/lib/third_party", ROOT + "/lib"]
import httplib2
from googlecloudsdk.api_lib.util import apis
from googlecloudsdk.core import properties
from googlecloudsdk.core.credentials import creds_context_managers
from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "monitoring_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

CHANNEL = dict(type="email", displayName="CtrlDB staging operator", labels={"email_address": "operator@example.invalid"}, userLabels={"managed_by": "ctrldb", "environment": "staging"}, enabled=True)
POLICY = dict(displayName="MongoDB staging vm heartbeat", userLabels={"managed_by": "ctrldb", "environment": "staging", "service": "mongodb", "check": "vm_heartbeat"}, enabled=True, combiner="OR",
              notificationChannels=["projects/example-project/notificationChannels/123"],
              conditions=[dict(displayName="vm_heartbeat", conditionAbsent=dict(filter='resource.type="global" AND metric.type="custom.googleapis.com/ctrldb/heartbeat"', duration="900s", trigger=dict(count=1)))],
              alertStrategy=dict(autoClose="1800s", notificationPrompts=["OPENED", "CLOSED"]))
DESCRIPTOR = dict(type="custom.googleapis.com/ctrldb/check_status", metricKind="GAUGE", valueType="DOUBLE", displayName="CtrlDB check_status", description="CtrlDB host-published health gauge",
                  labels=[dict(key="check", valueType="STRING")])
CASES = {
    "metric-descriptor": (DESCRIPTOR, "https://monitoring.googleapis.com/v3/projects/example-project/metricDescriptors"),
    "alert-channel": (CHANNEL, "https://monitoring.googleapis.com/v3/projects/example-project/notificationChannels"),
    "alert-policy": (POLICY, "https://monitoring.googleapis.com/v3/projects/example-project/alertPolicies"),
}


class HTTP:
    def __init__(self, status, response):
        self.calls, self.status, self.response = [], status, response

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        data = self.response if self.status == 200 else {"error": {"code": self.status, "message": "synthetic failure"}}
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(data).encode()


class MonitoringSDKTest(unittest.TestCase):
    def check_request(self, kind, status):
        payload, endpoint = CASES[kind]
        suffix = {"alert-channel": "notificationChannels/9", "alert-policy": "alertPolicies/9", "metric-descriptor": "metricDescriptors/" + DESCRIPTOR["type"]}[kind]
        response = dict(payload, name="projects/example-project/" + suffix)
        target = dict(account="operator@example.invalid", project="example-project", kind=kind, requestId="11111111-2222-4333-8444-555555555555", body=payload)
        http = HTTP(status, response)
        client = monitoring_v3_client.MonitoringV3(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
            if status == 200:
                self.assertEqual(json.loads(bridge.insert(ROOT, target)), response)
            else:
                with self.assertRaises(Exception):
                    bridge.insert(ROOT, target)
            get.assert_called_once_with("monitoring", "v3", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, sent = http.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(uri.split("?")[0], endpoint)
        self.assertEqual(sent, payload)
        self.assertEqual(properties.VALUES.core.account.Get(), target["account"])
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_exact_single_requests(self):
        for kind in CASES:
            with self.subTest(kind=kind):
                self.check_request(kind, 200)

    def test_no_retry_for_denied_conflict_throttling_or_uncertainty(self):
        for kind in CASES:
            for status in (403, 409, 429, 500, 503):
                with self.subTest(kind=kind, status=status):
                    self.check_request(kind, status)

    def test_unknown_kind_dispatches_nothing(self):
        with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
            bridge.insert(ROOT, dict(account="operator@example.invalid", project="example-project", kind="alert-policy-delete", body={}))
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
