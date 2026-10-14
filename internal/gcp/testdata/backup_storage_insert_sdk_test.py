# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline protected storage request serialization against the installed SDK; no credentials or network."""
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
from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v3 import cloudresourcemanager_v3_client
from googlecloudsdk.generated_clients.apis.iam.v2 import iam_v2_client
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "backup_storage_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

BUCKET = dict(name="example-backups", location="us-central1", storageClass="STANDARD", labels={"managed-by": "ctrldb"}, iamConfiguration=dict(publicAccessPrevention="enforced", uniformBucketLevelAccess=dict(enabled=True)), versioning=dict(enabled=False), softDeletePolicy=dict(retentionDurationSeconds="2592000"))
POLICY = dict(bindings=[dict(role="roles/storage.objectUser", members=["serviceAccount:ctrldb-host@example-project.iam.gserviceaccount.com"])], etag="CAE=", version=1)
DENY = dict(displayName="CtrlDB permanent-home protection", annotations={"ctrldb-environment": "staging", "ctrldb-bucket-class": "permanent-home"}, rules=[dict(denyRule=dict(deniedPrincipals=["principalSet://goog/public:all"], deniedPermissions=["storage.googleapis.com/objects.delete"], denialCondition=dict(expression="resource.matchTagId('tagKeys/1', 'tagValues/2')")))])
OPERATION = dict(name="operations/1", done=False)
# The deny-policy parent is the URL-encoded attachment name, exactly as gcloud
# passes it; path expansion therefore escapes its literal %2F once more.
CASES = {
    "backup-tag-key": ("cloudresourcemanager", "v3", cloudresourcemanager_v3_client.CloudresourcemanagerV3, "POST", "https://cloudresourcemanager.googleapis.com/v3/tagKeys", dict(parent="projects/123456789", shortName="ctrldb-protected", description="d"), OPERATION, {}),
    "backup-tag-home": ("cloudresourcemanager", "v3", cloudresourcemanager_v3_client.CloudresourcemanagerV3, "POST", "https://cloudresourcemanager.googleapis.com/v3/tagValues", dict(parent="tagKeys/1", shortName="permanent-home", description="d"), OPERATION, {}),
    "backup": ("storage", "v1", storage_v1_client.StorageV1, "POST", "https://storage.googleapis.com/storage/v1/b", BUCKET, dict(BUCKET, generation="1", timeCreated="2026-10-14T01:00:00.123456789Z", updated="2026-10-14T01:00:00.123456789Z"), {}),
    "backup-iam": ("storage", "v1", storage_v1_client.StorageV1, "PUT", "https://storage.googleapis.com/storage/v1/b/example-backups/iam", POLICY, dict(POLICY, etag="CAI="), dict(bucket="example-backups")),
    "backup-tag-binding": ("cloudresourcemanager", "v3", cloudresourcemanager_v3_client.CloudresourcemanagerV3, "POST", "https://cloudresourcemanager.googleapis.com/v3/tagBindings", dict(parent="//storage.googleapis.com/projects/_/buckets/example-backups", tagValue="tagValues/2"), OPERATION, dict(location="us-central1")),
    "backup-deny": ("iam", "v2", iam_v2_client.IamV2, "POST", "https://iam.googleapis.com/v2/policies/cloudresourcemanager.googleapis.com%252Fprojects%252F123456789/denypolicies", DENY, OPERATION, dict(parent="policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies", policyId="ctrldb-staging-backup-home")),
}


class HTTP:
    def __init__(self, status, response):
        self.calls, self.status, self.response = [], status, response

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        data = self.response if self.status == 200 else {"error": {"code": self.status, "message": "synthetic failure"}}
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(data).encode()


class BackupStorageSDKTest(unittest.TestCase):
    def check_request(self, kind, status):
        service, version, factory, verb, endpoint, payload, response, extra = CASES[kind]
        target = dict(account="operator@example.invalid", project="example-project", kind=kind, requestId="11111111-2222-4333-8444-555555555555", body=payload, **extra)
        http = HTTP(status, response)
        client = factory(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
            if status == 200:
                self.assertEqual(json.loads(bridge.insert(ROOT, target)), response)
            else:
                with self.assertRaises(Exception):
                    bridge.insert(ROOT, target)
            get.assert_called_once_with(service, version, http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, sent = http.calls[0]
        self.assertEqual(method, verb)
        self.assertEqual(uri.split("?")[0], endpoint)
        if kind == "backup-deny":
            self.assertIn("policyId=ctrldb-staging-backup-home", uri)
        if kind == "backup":
            self.assertIn("project=example-project", uri)
            self.assertIn("enableObjectRetention=False", uri)
        if kind == "backup-tag-binding":
            # Regional resources use the location-specific Tags endpoint.
            self.assertEqual(properties.VALUES.api_endpoint_overrides.cloudresourcemanager.Get(), "https://us-central1-cloudresourcemanager.googleapis.com/")
        self.assertEqual(sent, payload)
        self.assertEqual(properties.VALUES.core.account.Get(), target["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), target["project"])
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
            bridge.insert(ROOT, dict(account="operator@example.invalid", project="example-project", kind="backup-delete", body={}))
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
