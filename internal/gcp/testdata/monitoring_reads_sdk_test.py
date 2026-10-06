# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline alert-policy and publication reads against the installed SDK; no credentials or network."""
import contextlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlparse

ROOT = sys.argv.pop(1)
sys.path[:0] = [ROOT + "/lib/third_party", ROOT + "/lib"]
import httplib2
from googlecloudsdk.api_lib.util import apis
from googlecloudsdk.core.credentials import creds_context_managers
from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_client


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent.parent / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


policies = load("monitoring_policies")
published = load("monitoring_published")
POLICY_TARGET = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012", environment="staging")
PUBLISHED_TARGET = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012", vm="example-vm:987654321012345678")
PREFIX = "custom.googleapis.com/ctrldb/"


class HTTP:
    def __init__(self, replies):
        self.calls, self.replies = [], list(replies)

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method))
        status, data = self.replies.pop(0)
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), json.dumps(data).encode()


@contextlib.contextmanager
def sdk(http):
    client = monitoring_v3_client.MonitoringV3(get_credentials=False, http=http)
    with mock.patch.object(apis, "GetClientInstance", return_value=client), mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
        yield client
    assert client.num_retries == 0


def descriptor(name, labels=()):
    return dict(name="projects/example-project/metricDescriptors/" + PREFIX + name, type=PREFIX + name, metricKind="GAUGE", valueType="DOUBLE", labels=[dict(key=k) for k in labels])


class PolicyReadTest(unittest.TestCase):
    def test_filtered_paginated_projection(self):
        first = dict(name="projects/example-project/alertPolicies/2", displayName="b", userLabels=dict(managed_by="ctrldb", environment="staging"), enabled=True, creationRecord=dict(mutateTime="2026-10-06T00:00:00Z"))
        second = dict(name="projects/123456789012/alertPolicies/1", displayName="a", userLabels=dict(managed_by="ctrldb", environment="staging"))
        http = HTTP([(200, dict(alertPolicies=[first], nextPageToken="t1")), (200, dict(alertPolicies=[second]))])
        with sdk(http):
            out = json.loads(policies.observe(ROOT, POLICY_TARGET))
        self.assertEqual([p["name"] for p in out["policies"]], [second["name"], first["name"]])
        self.assertNotIn("creationRecord", out["policies"][1])
        self.assertEqual(out["schema"], "MonitoringPoliciesV1")
        query = parse_qs(urlparse(http.calls[0][0]).query)
        self.assertEqual(query["filter"], ['user_labels.managed_by = "ctrldb" AND user_labels.environment = "staging"'])
        self.assertEqual(len(http.calls), 2)

    def test_foreign_policy_repeated_token_and_errors_refuse_without_retry(self):
        foreign = dict(alertPolicies=[dict(name="projects/other-project/alertPolicies/1")])
        for replies in ([(200, foreign)], [(200, dict(nextPageToken="t")), (200, dict(nextPageToken="t"))], [(500, dict(error=dict(code=500)))], [(429, dict(error=dict(code=429)))]):
            http = HTTP(replies)
            with self.subTest(replies=replies), sdk(http), self.assertRaises(Exception):
                policies.observe(ROOT, POLICY_TARGET)
            self.assertEqual(len(http.calls), len(replies))

    def test_invalid_environment_dispatches_nothing(self):
        with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
            policies.observe(ROOT, dict(POLICY_TARGET, environment='x" OR "1'))
        get.assert_not_called()


class PublishedReadTest(unittest.TestCase):
    def test_descriptors_and_newest_heartbeat_for_one_vm(self):
        series = dict(timeSeries=[dict(metric=dict(type=PREFIX + "heartbeat", labels=dict(vm=PUBLISHED_TARGET["vm"])), points=[dict(interval=dict(endTime="2026-10-06T21:05:00Z"), value=dict(doubleValue=1)), dict(interval=dict(endTime="2026-10-06T21:00:00Z"), value=dict(doubleValue=1))])])
        http = HTTP([(200, dict(metricDescriptors=[descriptor("heartbeat", ["vm"]), descriptor("check_status", ["check"])])), (200, series)])
        with sdk(http):
            out = json.loads(published.observe(ROOT, PUBLISHED_TARGET))
        self.assertEqual(out["heartbeat"], "2026-10-06T21:05:00Z")
        self.assertEqual([d["type"] for d in out["descriptors"]], [PREFIX + "check_status", PREFIX + "heartbeat"])
        self.assertEqual(out["descriptors"][0]["labels"], [dict(key="check", valueType="STRING")])
        query = parse_qs(urlparse(http.calls[1][0]).query)
        self.assertEqual(query["filter"], ['metric.type = "%sheartbeat" AND metric.labels.vm = "%s"' % (PREFIX, PUBLISHED_TARGET["vm"])])

    def test_no_heartbeat_descriptor_skips_series_read(self):
        http = HTTP([(200, dict(metricDescriptors=[descriptor("check_status", ["check"])]))])
        with sdk(http):
            out = json.loads(published.observe(ROOT, PUBLISHED_TARGET))
        self.assertIsNone(out["heartbeat"])
        self.assertEqual(len(http.calls), 1)

    def test_foreign_descriptor_ambiguous_series_and_errors_refuse(self):
        foreign = dict(descriptor("heartbeat", ["vm"]), name="projects/other/metricDescriptors/" + PREFIX + "heartbeat")
        two = dict(timeSeries=[dict(points=[]), dict(points=[])])
        for replies in ([(200, dict(metricDescriptors=[foreign]))], [(200, dict(metricDescriptors=[descriptor("heartbeat", ["vm"])])), (200, two)], [(503, dict(error=dict(code=503)))]):
            http = HTTP(replies)
            with self.subTest(replies=replies), sdk(http), self.assertRaises(Exception):
                published.observe(ROOT, PUBLISHED_TARGET)
            self.assertEqual(len(http.calls), len(replies))

    def test_invalid_vm_label_dispatches_nothing(self):
        with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
            published.observe(ROOT, dict(PUBLISHED_TARGET, vm='vm" OR "1'))
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
