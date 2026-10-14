# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Offline SDK 586 numeric disk resize shape; no credentials or network.

This proves serialization, not server acceptance of numeric resize selectors.

Usage: python3 -I -S this_file.py /path/to/google-cloud-sdk
"""
import contextlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

ROOT = sys.argv.pop(1)
sys.path[:0] = [ROOT + "/lib/third_party", ROOT + "/lib"]
import httplib2
from googlecloudsdk.api_lib.util import apis
from googlecloudsdk.core import properties
from googlecloudsdk.core.credentials import creds_context_managers
from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "disk_resize.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

TARGET = dict(account="operator@example.invalid", project="example-project",
              zone="us-central1-a", diskId="4001", diskName="ctrldb-example-disk",
              requestId="11111111-2222-4333-8444-555555555555", oldSizeGiB=100, newSizeGiB=200)


class HTTP:
    def __init__(self, status):
        self.status = status
        self.calls = []

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, body))
        result = ({"id": "3001", "name": "operation-example", "status": "RUNNING",
                   "targetId": TARGET["diskId"], "operationType": "resize",
                   "clientOperationId": TARGET["requestId"], "user": TARGET["account"]}
                  if self.status == 200 else
                  {"error": {"code": self.status, "message": "synthetic failure"}})
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(result).encode()


class DiskResizeSDKTest(unittest.TestCase):
    def run_bridge(self, status):
        http = HTTP(status)
        client = compute_v1_client.ComputeV1(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if status == 200:
                result = json.loads(bridge.resize(ROOT, TARGET))
                self.assertEqual(result["targetId"], TARGET["diskId"])
                self.assertEqual(result["operationType"], "resize")
                self.assertEqual(result["clientOperationId"], TARGET["requestId"])
                self.assertEqual(result["user"], TARGET["account"])
            else:
                with self.assertRaises(Exception):
                    bridge.resize(ROOT, TARGET)
            get.assert_called_once_with("compute", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, body = http.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(json.loads(body), {"sizeGb": "200"})
        self.assertEqual(urlsplit(uri).path,
                         "/compute/v1/projects/example-project/zones/us-central1-a/disks/4001/resize")
        self.assertEqual(parse_qs(urlsplit(uri).query)["requestId"], [TARGET["requestId"]])

    def test_numeric_id_and_original_operation(self):
        self.run_bridge(200)
        self.assertEqual(properties.VALUES.core.account.Get(), TARGET["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), TARGET["project"])
        self.assertEqual(properties.VALUES.api_endpoint_overrides.compute.Get(), "https://compute.googleapis.com/compute/v1/")
        self.assertFalse(properties.VALUES.core.log_http.GetBool())
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_errors_never_retry(self):
        for status in (403, 404, 409, 429, 500, 503):
            with self.subTest(status=status):
                self.run_bridge(status)


if __name__ == "__main__":
    unittest.main()
