# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Exercise real generated SDK clients using offline HTTP responses."""
import contextlib
import copy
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
from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_client
from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_client

spec = importlib.util.spec_from_file_location("status_reader", Path(__file__).parent.parent / "deployment_status_read.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
TARGET = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012", instance="example-vm", instanceId="987654321", zone="us-central1-a", at="2026-10-14T12:00:00Z")
VM = dict(id=TARGET["instanceId"], name=TARGET["instance"], zone="projects/example-project/zones/us-central1-a", creationTimestamp="2026-10-13T12:00:00Z", status="RUNNING")


class HTTP:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def request(self, uri, method="GET", **kwargs):
        self.calls.append((uri, method))
        if method != "GET":
            raise AssertionError("mutation")
        status, data = self.replies.pop(0)
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), json.dumps(data).encode()


@contextlib.contextmanager
def sdk(http):
    clients = dict(compute=compute_v1_client.ComputeV1(get_credentials=False, http=http), monitoring=monitoring_v3_client.MonitoringV3(get_credentials=False, http=http))
    def get(name, version, **kwargs):
        return clients[name]
    with mock.patch.object(apis, "GetClientInstance", side_effect=get), mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
        yield
    assert clients["compute"].num_retries == 0


def series(metric, labels, value=0):
    return dict(metric=dict(type=metric, labels=labels), resource=dict(type="gce_instance", labels=dict(project_id=TARGET["project"], instance_id=TARGET["instanceId"], zone=TARGET["zone"])), metricKind="GAUGE", valueType="DOUBLE", points=[dict(interval=dict(endTime="2026-10-14T11:59:00Z"), value=dict(doubleValue=value))])


class StatusSDKTest(unittest.TestCase):
    def test_zero_cpu_label_pagination_and_get_only(self):
        first = dict(timeSeries=[series(reader.PREFIX + "check_status", dict(check="mongodb_primary"))], nextPageToken="next")
        cpu = dict(timeSeries=[series(reader.CPU, dict(instance_name=TARGET["instance"]), 1.2)])
        http = HTTP([(200, VM), (200, first), (200, {})] + [(200, {})] * 7 + [(200, cpu), (200, VM)])
        with sdk(http):
            out = json.loads(reader.observe(ROOT, TARGET))
        self.assertEqual(len(out["points"]), 2)
        self.assertEqual(out["points"][1]["value"], 0)
        self.assertEqual(out["points"][0]["value"], 1.2)
        self.assertFalse(http.replies)
        for uri, method in http.calls:
            self.assertEqual(method, "GET")
            self.assertIn("example-project", uri)
        query = parse_qs(urlparse(http.calls[1][0]).query)
        self.assertIn('resource.labels.instance_id = "987654321"', query["filter"][0])
        self.assertEqual(query["view"], ["FULL"])
        self.assertEqual(parse_qs(urlparse(http.calls[2][0]).query)["pageToken"], ["next"])

    def test_absent_and_replaced_vm_skip_metrics(self):
        for response in [(404, dict(error=dict(code=404))), (200, dict(VM, id="987654322"))]:
            http = HTTP([response])
            with self.subTest(response=response), sdk(http):
                out = json.loads(reader.observe(ROOT, TARGET))
            self.assertEqual(out["points"], [])
            self.assertEqual(len(http.calls), 1)

    def test_errors_and_drift_refuse_without_retries(self):
        cases = [[(403, dict(error=dict(code=403)))], [(200, VM), (503, dict(error=dict(code=503)))], [(200, VM)] + [(200, {})] * 9 + [(200, dict(VM, status="STOPPING"))], [(200, VM), (200, dict(nextPageToken="t")), (200, dict(nextPageToken="t"))]]
        for replies in cases:
            http = HTTP(replies)
            with self.subTest(replies=replies), sdk(http), self.assertRaises(Exception):
                reader.observe(ROOT, TARGET)
            self.assertFalse(http.replies)

    def test_foreign_and_conflicting_series_rejected(self):
        good = series(reader.CPU, dict(instance_name=TARGET["instance"]))
        cases = []
        foreign = copy.deepcopy(good)
        foreign["resource"]["labels"]["instance_id"] = "111"
        cases.append([foreign])
        foreign = copy.deepcopy(good)
        foreign["metric"]["labels"]["instance_name"] = "other-vm"
        cases.append([foreign])
        missing = copy.deepcopy(good)
        missing["points"][0]["value"] = {}
        cases.append([missing])
        conflict = copy.deepcopy(good)
        conflict["points"][0]["value"]["doubleValue"] = 1
        cases.append([good, conflict])
        for items in cases:
            with self.subTest(items=items), self.assertRaises(ValueError):
                reader.project_series(dict(timeSeries=items), reader.CPU, TARGET, {}, reader.timestamp("2026-10-14T11:00:00Z"), reader.timestamp(TARGET["at"]))

    def test_invalid_target_never_constructs_client(self):
        with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
            reader.observe(ROOT, dict(TARGET, instance='bad" OR "1'))
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
