# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline teardown observations against the installed SDK; no credentials or network."""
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
from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v1 import cloudresourcemanager_v1_client
from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v3 import cloudresourcemanager_v3_client
from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_client
from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_client
from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_client
from googlecloudsdk.generated_clients.apis.secretmanager.v1 import secretmanager_v1_client
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client
from googlecloudsdk.generated_clients.apis.storagetransfer.v1 import storagetransfer_v1_client


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent.parent / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


read = load("teardown_read")
BASE = dict(account="operator@example.invalid", project="example-project")
CLIENTS = {
    ("compute", "v1"): compute_v1_client.ComputeV1,
    ("iam", "v1"): iam_v1_client.IamV1,
    ("cloudresourcemanager", "v1"): cloudresourcemanager_v1_client.CloudresourcemanagerV1,
    ("cloudresourcemanager", "v3"): cloudresourcemanager_v3_client.CloudresourcemanagerV3,
    ("monitoring", "v3"): monitoring_v3_client.MonitoringV3,
    ("secretmanager", "v1"): secretmanager_v1_client.SecretmanagerV1,
    ("storage", "v1"): storage_v1_client.StorageV1,
    ("storagetransfer", "v1"): storagetransfer_v1_client.StoragetransferV1,
}


class HTTP:
    def __init__(self, replies):
        self.calls, self.replies = [], list(replies)

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body) if body else None))
        status, data = self.replies.pop(0)
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), json.dumps(data).encode()


@contextlib.contextmanager
def sdk(http):
    made = []

    def get(api, version, **kwargs):
        client = CLIENTS[(api, version)](get_credentials=False, http=http)
        made.append(client)
        return client
    with mock.patch.object(apis, "GetClientInstance", side_effect=get), mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
        yield
    assert made and all(c.num_retries == 0 for c in made)


# kind → (extra target fields, method, path suffix, 200 reply)
CASES = {
    "compute-firewall": (dict(name="7001"), "GET", "/projects/example-project/global/firewalls/7001", dict(id="7001", name="app")),
    "compute-network": (dict(name="7002"), "GET", "/projects/example-project/global/networks/7002", dict(id="7002", name="vpc")),
    "compute-address": (dict(name="7003", scope="asia-south1"), "GET", "/projects/example-project/regions/asia-south1/addresses/7003", dict(id="7003", name="ip")),
    "compute-router": (dict(name="7004", scope="asia-south1"), "GET", "/projects/example-project/regions/asia-south1/routers/7004", dict(id="7004", name="router")),
    "compute-subnetwork": (dict(name="7005", scope="asia-south1"), "GET", "/projects/example-project/regions/asia-south1/subnetworks/7005", dict(id="7005", name="subnet")),
    "compute-instance": (dict(name="7006", scope="asia-south1-a"), "GET", "/projects/example-project/zones/asia-south1-a/instances/7006", dict(id="7006", name="vm")),
    "compute-disk": (dict(name="7007", scope="asia-south1-a"), "GET", "/projects/example-project/zones/asia-south1-a/disks/7007", dict(id="7007", name="data")),
    "compute-operation": (dict(name="operation-1", scopeKind="zone", scope="asia-south1-a"), "GET", "/projects/example-project/zones/asia-south1-a/operations/operation-1", dict(name="operation-1", status="DONE")),
    "service-account": (dict(name="104000000000000000001"), "GET", "/v1/projects/-/serviceAccounts/104000000000000000001", dict(uniqueId="104000000000000000001", email="h@example-project.iam.gserviceaccount.com")),
    "iam-role": (dict(name="projects/example-project/roles/ctrldbHostMetrics_x"), "GET", "/v1/projects/example-project/roles/ctrldbHostMetrics_x", dict(name="projects/example-project/roles/ctrldbHostMetrics_x", etag="BwX=")),
    "project-policy": (dict(name="example-project"), "POST", "/v1/projects/example-project:getIamPolicy", dict(etag="BwX=", version=3, bindings=[])),
    "secret": (dict(name="projects/123/secrets/s"), "GET", "/v1/projects/123/secrets/s", dict(name="projects/123/secrets/s", etag='"1"')),
    "tag-binding": (dict(name="tagBindings/%2F%2Fstorage.googleapis.com%2Fprojects%2F_%2Fbuckets%2Fb/tagValues/2", location="asia-south1", parent="//storage.googleapis.com/projects/_/buckets/b"), "GET", "/v3/tagBindings", dict(tagBindings=[dict(name="tagBindings/%2F%2Fstorage.googleapis.com%2Fprojects%2F_%2Fbuckets%2Fb/tagValues/2", parent="//storage.googleapis.com/projects/_/buckets/b", tagValue="tagValues/2")])),
    "tag-key": (dict(name="tagKeys/1"), "GET", "/v3/tagKeys/1", dict(name="tagKeys/1", etag="k")),
    "tag-value": (dict(name="tagValues/2"), "GET", "/v3/tagValues/2", dict(name="tagValues/2", etag="v")),
    "bucket": (dict(name="example-backups"), "GET", "/storage/v1/b/example-backups", dict(name="example-backups", generation="1", metageneration="3")),
    "objects": (dict(name="example-backups"), "GET", "/storage/v1/b/example-backups/o", dict(items=[dict(name="a", generation="1", size="2")])),
    "alert-policy": (dict(name="projects/example-project/alertPolicies/1"), "GET", "/v3/projects/example-project/alertPolicies/1", dict(name="projects/example-project/alertPolicies/1")),
    "alert-channel": (dict(name="projects/example-project/notificationChannels/2"), "GET", "/v3/projects/example-project/notificationChannels/2", dict(name="projects/example-project/notificationChannels/2")),
    "metric-descriptor": (dict(name="projects/example-project/metricDescriptors/custom.googleapis.com/ctrldb/host/heartbeat"), "GET", "/v3/projects/example-project/metricDescriptors/custom.googleapis.com/ctrldb/host/heartbeat", dict(type="custom.googleapis.com/ctrldb/host/heartbeat")),
    "transfer-job": (dict(name="transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f"), "GET", "/v1/transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f", dict(name="transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f", status="ENABLED")),
}


class TeardownReadTest(unittest.TestCase):
    def observe(self, kind, status, reply):
        extra = CASES[kind][0]
        http = HTTP([(status, reply if status == 200 else dict(error=dict(code=status)))])
        with sdk(http):
            if status in (200, 404):
                out = read.observe(ROOT, dict(BASE, kind=kind, **extra))
            else:
                with self.assertRaises(Exception):
                    read.observe(ROOT, dict(BASE, kind=kind, **extra))
                out = None
        self.assertEqual(len(http.calls), 1, kind)
        return out, http.calls[0]

    def test_every_kind_reads_one_recorded_resource(self):
        self.assertEqual(sorted(CASES), sorted(read.KINDS))
        for kind, (_, method, path, reply) in CASES.items():
            out, (uri, sent, _) = self.observe(kind, 200, reply)
            self.assertEqual(sent, method, kind)
            self.assertTrue(urlparse(uri).path.endswith(path), (kind, urlparse(uri).path))
            self.assertTrue(out["exists"], kind)
            if kind == "objects":
                # apitools serializes booleans as Python literals; the GCS JSON API
                # accepts this form (gsutil's apitools client sends the same).
                self.assertEqual(parse_qs(urlparse(uri).query).get("versions"), ["True"])
                self.assertEqual(out["resource"]["objects"], reply["items"])

    def test_only_not_found_means_absent(self):
        for kind in CASES:
            if kind in ("tag-binding", "objects"):
                continue
            out, _ = self.observe(kind, 404, None)
            self.assertEqual(out, {"exists": False, "resource": None}, kind)
            for status in (403, 409, 500, 503):
                self.observe(kind, status, None)
        out, _ = self.observe("tag-binding", 200, dict(tagBindings=[]))
        self.assertFalse(out["exists"])

    def test_retained_deny_policy_dispatches_nothing(self):
        target = dict(BASE, kind="deny-policy", name="policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123/denypolicies/retained", etag='W/"opaque"')
        with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(Exception):
            read.observe(ROOT, target)
        get.assert_not_called()

    def test_invalid_targets_dispatch_nothing(self):
        for target in (dict(kind="compute-disk", name="1"), dict(kind="compute-operation", name="o", scopeKind="planet", scope="x"),
                       dict(kind="tag-binding", name="t", location="asia-south1"), dict(kind="unknown", name="x"), dict(kind="secret")):
            with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(Exception):
                read.observe(ROOT, dict(BASE, **target))
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
