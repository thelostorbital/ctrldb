# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline escrow request serialization against the installed SDK; no credentials or network."""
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
from googlecloudsdk.generated_clients.apis.secretmanager.v1 import secretmanager_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "escrow_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

ROLE = dict(roleId="ctrldbEscrowWriter_staging", role=dict(title="CtrlDB escrow writer staging", description="CtrlDB add-only escrow secret version writer for staging (ctrldb.ctrlboard.dev/iam-catalog/d159-v2)", includedPermissions=["secretmanager.versions.add"], stage="GA"))
SECRET = dict(secretId="ctrldb-staging-escrow-root", secret=dict(labels={"managed-by": "ctrldb", "environment": "staging", "purpose": "escrow"}, replication=dict(userManaged=dict(replicas=[dict(location="us-central1")]))))
POLICY = dict(bindings=[dict(role="projects/example-project/roles/ctrldbEscrowWriter_staging", members=["serviceAccount:ctrldb-host@example-project.iam.gserviceaccount.com"])], etag="ACAB", version=3)


class HTTP:
    def __init__(self, status, response):
        self.calls, self.status, self.response = [], status, response

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        data = self.response if self.status == 200 else {"error": {"code": self.status, "message": "synthetic failure"}}
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(data).encode()


class EscrowSDKTest(unittest.TestCase):
    def check_request(self, kind, status):
        if kind == "escrow-writer":
            service, payload, factory = "iam", ROLE, iam_v1_client.IamV1
            response = dict(ROLE["role"], name="projects/example-project/roles/ctrldbEscrowWriter_staging", etag="AQAB")
            endpoint, body = "https://iam.googleapis.com/v1/projects/example-project/roles", ROLE
        elif kind.endswith("-binding"):
            service, payload, factory = "secretmanager", POLICY, secretmanager_v1_client.SecretmanagerV1
            response = dict(POLICY, etag="BwYAAAAB")
            endpoint = "https://secretmanager.googleapis.com/v1/projects/example-project/secrets/ctrldb-staging-escrow-root:setIamPolicy"
            body = dict(policy=POLICY, updateMask="bindings,etag")
        else:
            service, payload, factory = "secretmanager", SECRET, secretmanager_v1_client.SecretmanagerV1
            response = dict(SECRET["secret"], name="projects/123456789/secrets/ctrldb-staging-escrow-root", createTime="2026-10-06T00:00:00Z", etag='"abc"')
            endpoint, body = "https://secretmanager.googleapis.com/v1/projects/example-project/secrets", SECRET["secret"]
        target = dict(account="operator@example.invalid", project="example-project", kind=kind, requestId="11111111-2222-4333-8444-555555555555", body=payload)
        if kind.endswith("-binding"):
            target["secret"] = "projects/example-project/secrets/ctrldb-staging-escrow-root"
        http = HTTP(status, response)
        client = factory(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
            if status == 200:
                self.assertEqual(json.loads(bridge.insert(ROOT, target)), response)
            else:
                with self.assertRaises(Exception):
                    bridge.insert(ROOT, target)
            get.assert_called_once_with(service, "v1", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, sent = http.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(uri.split("?")[0], endpoint)
        if kind == "escrow-root":
            self.assertIn("secretId=ctrldb-staging-escrow-root", uri)
        self.assertEqual(sent, body)
        self.assertEqual(properties.VALUES.core.account.Get(), target["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), target["project"])
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_exact_role_secret_and_grant_requests(self):
        for kind in ("escrow-writer", "escrow-root", "escrow-root-binding"):
            with self.subTest(kind=kind):
                self.check_request(kind, 200)

    def test_no_retry_for_denied_conflict_throttling_or_uncertainty(self):
        for kind in ("escrow-writer", "escrow-root", "escrow-root-binding"):
            for status in (403, 409, 429, 500, 503):
                with self.subTest(kind=kind, status=status):
                    self.check_request(kind, status)


if __name__ == "__main__":
    unittest.main()
