# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Offline contract check against installed SDK, using a fake HTTP transport.

Usage: python3 -I -S this_file.py /path/to/google-cloud-sdk
No credentials are loaded and no network calls are made.
"""
import contextlib
import copy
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
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "control_bucket_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

TARGET = dict(account="operator@example.invalid", project="example-project",
              body=dict(name="example-control", location="us-central1", storageClass="STANDARD",
                        labels={"managed-by": "ctrldb", "environment": "staging", "ctrldb-review": "a" * 40},
                        iamConfiguration={"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
                        versioning={"enabled": True}, softDeletePolicy={"retentionDurationSeconds": "2592000"}))
RESPONSE = dict(name="example-control", projectNumber="123456789", generation="1234567890123456",
                metageneration="1", timeCreated="2026-09-01T00:00:00Z", labels=TARGET["body"]["labels"])



class HTTP:
    def __init__(self, status, target):
        self.calls = []
        self.status = status
        self.response = dict(RESPONSE, name=target["body"]["name"], labels=target["body"]["labels"])

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(
            self.response if self.status == 200 else
            {"error": {"code": self.status, "message": "synthetic failure"}}).encode()


class ControlBucketInsertSDKTest(unittest.TestCase):
    def run_bridge(self, status, target=TARGET):
        http = HTTP(status, target)
        client = storage_v1_client.StorageV1(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if status == 200:
                expected = dict(http.response, timeCreated="2026-09-01T00:00:00+00:00")
                self.assertEqual(json.loads(bridge.insert(ROOT, target)), expected)
            else:
                with self.assertRaises(Exception):
                    bridge.insert(ROOT, target)
            get.assert_called_once_with("storage", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, body = http.calls[0]
        self.assertEqual(uri.split("?")[0], "https://storage.googleapis.com/storage/v1/b")
        self.assertEqual(method, "POST")
        self.assertEqual(body, target["body"])
        from urllib.parse import parse_qs, urlsplit
        query = parse_qs(urlsplit(uri).query)
        self.assertEqual(query["project"], [target["project"]])
        self.assertEqual(set(query), {"project", "fields", "alt", "enableObjectRetention"})
        self.assertEqual(query["enableObjectRetention"], ["False"])
        self.assertIn("generation", query["fields"][0].split(","))
        self.assertIn("projectNumber", query["fields"][0].split(","))
        self.assertIn("timeCreated", query["fields"][0].split(","))

    def test_success_exact_insert_request(self):
        self.run_bridge(200)
        self.assertEqual(properties.VALUES.core.account.Get(), TARGET["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), TARGET["project"])
        self.assertEqual(properties.VALUES.api_endpoint_overrides.storage.Get(), "https://storage.googleapis.com/storage/v1/")
        self.assertFalse(properties.VALUES.core.log_http.GetBool())
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_no_retry_on_denied_throttled_or_server_error(self):
        for status in (403, 409, 429, 500, 503):
            with self.subTest(status=status):
                self.run_bridge(status)

    def test_audit_profile_preserves_explicit_zero_and_never_locks_retention(self):
        target = copy.deepcopy(TARGET)
        target["body"]["name"] = "example-audit"
        target["body"]["softDeletePolicy"]["retentionDurationSeconds"] = "0"
        for status in (200, 403, 409, 429, 500, 503):
            with self.subTest(status=status):
                self.run_bridge(status, target)



if __name__ == "__main__":
    unittest.main()
