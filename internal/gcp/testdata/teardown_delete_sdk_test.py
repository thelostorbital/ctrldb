# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline disposable teardown deletions against the installed SDK; no credentials or network."""
import base64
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
from googlecloudsdk.generated_clients.apis.iam.v2 import iam_v2_client
from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_client
from googlecloudsdk.generated_clients.apis.secretmanager.v1 import secretmanager_v1_client
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client
from googlecloudsdk.generated_clients.apis.storagetransfer.v1 import storagetransfer_v1_client


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent.parent / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


teardown = load("teardown_delete")
RID = "11111111-2222-4333-8444-555555555555"
POLICY = dict(etag="BwX0", version=3, bindings=[dict(role="roles/viewer", members=["user:keep@example.invalid"])])
BASE = dict(account="operator@example.invalid", project="example-project")
CLIENTS = {
    ("cloudresourcemanager", "v1"): cloudresourcemanager_v1_client.CloudresourcemanagerV1,
    ("cloudresourcemanager", "v3"): cloudresourcemanager_v3_client.CloudresourcemanagerV3,
    ("compute", "v1"): compute_v1_client.ComputeV1,
    ("iam", "v1"): iam_v1_client.IamV1,
    ("iam", "v2"): iam_v2_client.IamV2,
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


# Deny-policy and tag-binding names carry the URL-encoded parent exactly as gcloud
# builds them (quote(parent, safe="")), so path expansion escapes %2F once more.
# kind → (extra target fields, HTTP method, path suffix, required query, body or None)
CASES = {
    "alert-channel": (dict(name="projects/example-project/notificationChannels/123"), "DELETE", "/v3/projects/example-project/notificationChannels/123", {"force": None}, None),
    "alert-policy": (dict(name="projects/example-project/alertPolicies/456"), "DELETE", "/v3/projects/example-project/alertPolicies/456", {}, None),
    "metric-descriptor": (dict(name="projects/example-project/metricDescriptors/custom.googleapis.com/ctrldb/host/heartbeat"), "DELETE", "/v3/projects/example-project/metricDescriptors/custom.googleapis.com/ctrldb/host/heartbeat", {}, None),
    "bucket": (dict(name="example-project-ctrldb-backup", metageneration="3"), "DELETE", "/storage/v1/b/example-project-ctrldb-backup", {"ifMetagenerationMatch": ["3"]}, None),
    "object": (dict(bucket="example-project-ctrldb-backup", name="staging/a b.json", generation="1700000000000001"), "DELETE", "/storage/v1/b/example-project-ctrldb-backup/o/staging%2Fa%20b.json", {"generation": ["1700000000000001"], "ifGenerationMatch": ["1700000000000001"]}, None),
    "secret": (dict(name="projects/123/secrets/ctrldb-staging-app-api", etag='"16a1b2"'), "DELETE", "/v1/projects/123/secrets/ctrldb-staging-app-api", {"etag": ['"16a1b2"']}, None),
    "deny-policy": (dict(name="policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123/denypolicies/ctrldb-backup", etag="W/\"abc\""), "DELETE", "/v2/policies/cloudresourcemanager.googleapis.com%252Fprojects%252F123/denypolicies/ctrldb-backup", {"etag": ['W/"abc"']}, None),
    "tag-binding": (dict(name="tagBindings/%2F%2Fstorage.googleapis.com%2Fprojects%2F_%2Fbuckets%2Fb/tagValues/456", location="asia-south1"), "DELETE", "/v3/tagBindings/%252F%252Fstorage.googleapis.com%252Fprojects%252F_%252Fbuckets%252Fb/tagValues/456", {}, None),
    "tag-key": (dict(name="tagKeys/111", etag="k1"), "DELETE", "/v3/tagKeys/111", {"etag": ["k1"]}, None),
    "tag-value": (dict(name="tagValues/222", etag="v1"), "DELETE", "/v3/tagValues/222", {"etag": ["v1"]}, None),
    "compute-firewall": (dict(name="7001", requestId=RID), "DELETE", "/projects/example-project/global/firewalls/7001", {"requestId": [RID]}, None),
    "compute-network": (dict(name="7002", requestId=RID), "DELETE", "/projects/example-project/global/networks/7002", {"requestId": [RID]}, None),
    "compute-address": (dict(name="7003", requestId=RID, scope="asia-south1"), "DELETE", "/projects/example-project/regions/asia-south1/addresses/7003", {"requestId": [RID]}, None),
    "compute-router": (dict(name="7004", requestId=RID, scope="asia-south1"), "DELETE", "/projects/example-project/regions/asia-south1/routers/7004", {"requestId": [RID]}, None),
    "compute-subnetwork": (dict(name="7005", requestId=RID, scope="asia-south1"), "DELETE", "/projects/example-project/regions/asia-south1/subnetworks/7005", {"requestId": [RID]}, None),
    "compute-instance-protection": (dict(name="7006", requestId=RID, scope="asia-south1-a"), "POST", "/projects/example-project/zones/asia-south1-a/instances/7006/setDeletionProtection", {"requestId": [RID], "deletionProtection": ["False"]}, None),
    "compute-instance": (dict(name="7006", requestId=RID, scope="asia-south1-a"), "DELETE", "/projects/example-project/zones/asia-south1-a/instances/7006", {"requestId": [RID]}, None),
    "compute-disk": (dict(name="7007", requestId=RID, scope="asia-south1-a"), "DELETE", "/projects/example-project/zones/asia-south1-a/disks/7007", {"requestId": [RID]}, None),
    "service-account": (dict(name="104000000000000000001"), "DELETE", "/v1/projects/-/serviceAccounts/104000000000000000001", {}, None),
    "iam-role": (dict(name="projects/example-project/roles/ctrldbHostMetrics_x", etag="BwX0"), "DELETE", "/v1/projects/example-project/roles/ctrldbHostMetrics_x", {"etag": ["BwX0"]}, None),
    "project-binding": (dict(name="example-project", body=POLICY), "POST", "/v1/projects/example-project:setIamPolicy", {}, dict(policy=POLICY, updateMask="bindings,etag")),
    "transfer-job": (dict(name="transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f"), "PATCH", "/v1/transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f", {}, dict(projectId="example-project", transferJob=dict(status="DELETED"), updateTransferJobFieldMask="status")),
}


class TeardownDeleteTest(unittest.TestCase):
    def run_kind(self, kind, status):
        extra, _, _, _, _ = CASES[kind]
        target = dict(BASE, kind=kind, **extra)
        http = HTTP([(status, {} if status == 200 else dict(error=dict(code=status)))])
        with sdk(http):
            if status == 200:
                json.loads(teardown.delete(ROOT, target))
            else:
                with self.assertRaises(Exception):
                    teardown.delete(ROOT, target)
        self.assertEqual(len(http.calls), 1, kind)
        return http.calls[0]

    def test_each_kind_sends_exactly_one_preconditioned_delete(self):
        self.assertEqual(sorted(CASES), sorted(teardown.KINDS))
        for kind, (_, method, path, query, body) in CASES.items():
            for status in (200, 404, 409, 412, 503):
                uri, sent, payload = self.run_kind(kind, status)
                parsed = urlparse(uri)
                self.assertEqual(sent, method, kind)
                self.assertTrue(parsed.path.endswith(path), (kind, parsed.path))
                got = parse_qs(parsed.query)
                for key, want in query.items():
                    self.assertEqual(got.get(key), want, (kind, key, got))
                self.assertEqual(payload, body, kind)

    def test_role_etag_preserves_observed_bytes(self):
        for etag in ("+/8=", "-_8="):
            for status in (200, 409, 412, 503):
                with self.subTest(etag=etag, status=status):
                    target = dict(BASE, kind="iam-role", name="projects/example-project/roles/fixtureRole", etag=etag)
                    http = HTTP([(status, {} if status == 200 else dict(error=dict(code=status)))])
                    with sdk(http):
                        if status == 200:
                            teardown.delete(ROOT, target)
                        else:
                            with self.assertRaises(Exception):
                                teardown.delete(ROOT, target)
                    self.assertEqual(len(http.calls), 1)
                    uri, method, body = http.calls[0]
                    self.assertEqual(method, "DELETE")
                    self.assertEqual(urlparse(uri).path, "/v1/projects/example-project/roles/fixtureRole")
                    self.assertIsNone(body)
                    encoded = parse_qs(urlparse(uri).query)["etag"]
                    self.assertEqual(len(encoded), 1)
                    self.assertEqual(base64.b64decode(encoded[0], altchars=b"-_", validate=True), b"\xfb\xff")

    def test_malformed_role_etag_dispatches_nothing(self):
        for etag in ("-_8", "-_8=!", "-_ 8=", "%%%%"):
            with self.subTest(etag=etag):
                target = dict(BASE, kind="iam-role", name="projects/example-project/roles/fixtureRole", etag=etag)
                with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(Exception):
                    teardown.delete(ROOT, target)
                get.assert_not_called()

    def test_missing_preconditions_dispatch_nothing(self):
        refused = [
            dict(kind="secret", name="projects/123/secrets/s"),
            dict(kind="deny-policy", name="policies/p/denypolicies/d"),
            dict(kind="tag-key", name="tagKeys/1"),
            dict(kind="tag-value", name="tagValues/2"),
            dict(kind="bucket", name="b"),
            dict(kind="bucket", name="b", metageneration="x"),
            dict(kind="object", bucket="b", name="o"),
            dict(kind="object", name="o", generation="1"),
            dict(kind="tag-binding", name="tagBindings/x"),
            dict(kind="instance", name="i"),
            dict(kind="compute-disk", name="data", requestId=RID, scope="z"),
            dict(kind="compute-disk", name="7007", scope="z"),
            dict(kind="compute-disk", name="7007", requestId=RID),
            dict(kind="service-account", name="host@example-project.iam.gserviceaccount.com"),
            dict(kind="iam-role", name="projects/p/roles/r"),
            dict(kind="project-binding", name="example-project", body=dict(bindings=[])),
            dict(kind="project-binding", name="example-project", body=dict(etag="e", version=1, bindings=[])),
            dict(kind="secret", etag="e"),
        ]
        for extra in refused:
            with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(Exception):
                teardown.delete(ROOT, dict(BASE, **extra))
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
