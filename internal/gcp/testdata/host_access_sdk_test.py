# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline request serialization against the installed SDK; no credentials or network."""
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
from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_client
from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v1 import cloudresourcemanager_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "host_access_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

ROLE = dict(roleId="ctrldbHostRead_example", role=dict(title="CtrlDB host resource observer", description="ctrldb-provision/v1 review=" + "a" * 64, includedPermissions=["compute.disks.get", "compute.instances.get", "storage.buckets.get", "storage.objects.get"], stage="GA"))
POLICY = dict(bindings=[dict(role="roles/viewer", members=["user:other@example.invalid"])], etag="AQAB", version=3)

class HTTP:
    def __init__(self, status, response):
        self.calls, self.status, self.response = [], status, response
    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        data = self.response if self.status == 200 else {"error": {"code": self.status, "message": "synthetic failure"}}
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(data).encode()

class HostAccessSDKTest(unittest.TestCase):
    def check_request(self, kind, status):
        role = kind in ("host-read-role", "host-metrics-role")
        service = "iam" if role else "cloudresourcemanager"
        payload = ROLE if role else POLICY
        response = dict(ROLE["role"], name="projects/example-project/roles/ctrldbHostRead_example", etag="AQAB") if role else dict(POLICY, etag="AgAC", auditConfigs=[dict(service="storage.googleapis.com", auditLogConfigs=[dict(logType="DATA_WRITE")])])
        target = dict(account="operator@example.invalid", project="example-project", kind=kind, requestId="11111111-2222-4333-8444-555555555555", body=payload)
        http = HTTP(status, response)
        client = (iam_v1_client.IamV1 if role else cloudresourcemanager_v1_client.CloudresourcemanagerV1)(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
            if status == 200:
                self.assertEqual(json.loads(bridge.insert(ROOT, target)), response)
            else:
                with self.assertRaises(Exception):
                    bridge.insert(ROOT, target)
            get.assert_called_once_with(service, "v1", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, body = http.calls[0]
        self.assertEqual(method, "POST")
        endpoint = "https://iam.googleapis.com/v1/projects/example-project/roles" if role else "https://cloudresourcemanager.googleapis.com/v1/projects/example-project:setIamPolicy"
        self.assertEqual(uri.split("?")[0], endpoint)
        self.assertEqual(body, payload if role else dict(policy=POLICY, updateMask="bindings,etag,version"))
        self.assertEqual(properties.VALUES.core.account.Get(), target["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), target["project"])
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())
    def test_exact_role_and_conditional_policy_request(self):
        for kind in ("host-read-role", "host-read-binding", "host-metrics-role", "host-metrics-binding"):
            with self.subTest(kind=kind):
                self.check_request(kind, 200)
    def test_unknown_kind_dispatches_nothing(self):
        with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
            bridge.insert(ROOT, dict(account="operator@example.invalid", project="example-project", kind="host-metrics-delete", requestId="11111111-2222-4333-8444-555555555555", body={}))
        get.assert_not_called()
    def test_no_retry_for_denied_conflict_throttling_or_uncertainty(self):
        for kind in ("host-read-role", "host-read-binding", "host-metrics-role", "host-metrics-binding"):
            for status in (403, 409, 429, 500, 503):
                with self.subTest(kind=kind, status=status):
                    self.check_request(kind, status)

if __name__ == "__main__":
    unittest.main()
