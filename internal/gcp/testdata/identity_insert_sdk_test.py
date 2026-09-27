# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Offline contract check against installed SDK, using a fake HTTP transport.

Usage: python3 -I -S this_file.py /path/to/google-cloud-sdk
No credentials are loaded and no network calls are made.
"""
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

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "identity_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

TARGET = dict(account="operator@example.invalid", project="example-project", resourceId="host-identity",
              requestId="11111111-2222-4333-8444-555555555555",
              body=dict(accountId="ctrldb-example-host", serviceAccount=dict(displayName="CtrlDB host-identity",
                        description="ctrldb-provision/v1 review=" + "a" * 64)))
RESPONSE = dict(name="projects/example-project/serviceAccounts/ctrldb-example-host@example-project.iam.gserviceaccount.com",
                email="ctrldb-example-host@example-project.iam.gserviceaccount.com", projectId="example-project",
                uniqueId="123456789012345678901", etag="AQAB")


class HTTP:
    def __init__(self, status):
        self.calls = []
        self.status = status

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(
            RESPONSE if self.status == 200 else
            {"error": {"code": self.status, "message": "synthetic failure"}}).encode()


class IdentityInsertSDKTest(unittest.TestCase):
    def run_bridge(self, status):
        original = json.loads(json.dumps(TARGET))
        http = HTTP(status)
        client = iam_v1_client.IamV1(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if status == 200:
                self.assertEqual(json.loads(bridge.insert(ROOT, TARGET)), RESPONSE)
            else:
                with self.assertRaises(Exception):
                    bridge.insert(ROOT, TARGET)
            get.assert_called_once_with("iam", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, body = http.calls[0]
        self.assertEqual(uri.split("?")[0], "https://iam.googleapis.com/v1/projects/example-project/serviceAccounts")
        self.assertEqual(method, "POST")
        expected = json.loads(json.dumps(TARGET["body"]))
        self.assertEqual(TARGET, original)
        self.assertEqual(body, expected)
        from urllib.parse import parse_qs, urlsplit
        self.assertNotIn("requestId", parse_qs(urlsplit(uri).query))

    def test_success_exact_insert_request(self):
        self.run_bridge(200)
        self.assertEqual(properties.VALUES.core.account.Get(), TARGET["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), TARGET["project"])
        self.assertEqual(properties.VALUES.api_endpoint_overrides.iam.Get(), "https://iam.googleapis.com/")
        self.assertFalse(properties.VALUES.core.log_http.GetBool())
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_review_description_is_sent_unchanged(self):
        with mock.patch.dict(TARGET["body"]["serviceAccount"], description="ctrldb-provision/v1 review=" + "b" * 64):
            self.run_bridge(200)

    def test_no_retry_on_denied_throttled_or_server_error(self):
        for status in (403, 409, 429, 500, 503):
            with self.subTest(status=status):
                self.run_bridge(status)


if __name__ == "__main__":
    unittest.main()
