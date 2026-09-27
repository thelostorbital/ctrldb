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
from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "router_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

TARGET = dict(account="operator@example.invalid", project="example-project", region="us-central1", networkId="2001",
              subnetIds=["3001", "3002"], requestId="11111111-2222-4333-8444-555555555555",
              body=dict(name="ctrldb-example-router", network="projects/example-project/global/networks/ctrldb-example-network",
                        nats=[dict(name="ctrldb-example-nat", type="PUBLIC", autoNetworkTier="PREMIUM", natIpAllocateOption="AUTO_ONLY",
                                   sourceSubnetworkIpRangesToNat="LIST_OF_SUBNETWORKS", minPortsPerVm=64, enableDynamicPortAllocation=False,
                                   subnetworks=[dict(name="projects/example-project/regions/us-central1/subnetworks/ctrldb-example-" + name,
                                                     sourceIpRangesToNat=["PRIMARY_IP_RANGE"]) for name in ["main", "restore"]])]))


class HTTP:
    def __init__(self, status):
        self.calls = []
        self.status = status

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(
            {"id": "3001", "name": "operation-example", "status": "RUNNING"} if self.status == 200 else
            {"error": {"code": self.status, "message": "synthetic failure"}}).encode()


class RouterInsertSDKTest(unittest.TestCase):
    def run_bridge(self, status):
        original = json.loads(json.dumps(TARGET))
        http = HTTP(status)
        client = compute_v1_client.ComputeV1(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if status == 200:
                self.assertEqual(json.loads(bridge.insert(ROOT, TARGET)), {"id": "3001", "name": "operation-example", "status": "RUNNING"})
            else:
                with self.assertRaises(Exception):
                    bridge.insert(ROOT, TARGET)
            get.assert_called_once_with("compute", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, body = http.calls[0]
        self.assertEqual(uri.split("?")[0], "https://compute.googleapis.com/compute/v1/projects/example-project/regions/us-central1/routers")
        self.assertEqual(method, "POST")
        expected = json.loads(json.dumps(TARGET["body"]))
        expected["network"] = "projects/example-project/global/networks/2001"
        for i, subnet in enumerate(expected["nats"][0]["subnetworks"]):
            subnet["name"] = "projects/example-project/regions/us-central1/subnetworks/" + TARGET["subnetIds"][i]
        self.assertEqual(TARGET, original)
        self.assertEqual(body, expected)
        self.assertEqual(TARGET["body"]["network"], "projects/example-project/global/networks/ctrldb-example-network")
        from urllib.parse import parse_qs, urlsplit
        self.assertEqual(parse_qs(urlsplit(uri).query)["requestId"], [TARGET["requestId"]])

    def test_success_exact_insert_request(self):
        self.run_bridge(200)
        self.assertEqual(properties.VALUES.core.account.Get(), TARGET["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), TARGET["project"])
        self.assertEqual(properties.VALUES.api_endpoint_overrides.compute.Get(), "https://compute.googleapis.com/compute/v1/")
        self.assertFalse(properties.VALUES.core.log_http.GetBool())
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_review_description_is_sent_unchanged(self):
        with mock.patch.dict(TARGET["body"], description="ctrldb-provision/v1 review=" + "a" * 64):
            self.run_bridge(200)

    def test_no_retry_on_denied_throttled_or_server_error(self):
        for status in (403, 409, 429, 500, 503):
            with self.subTest(status=status):
                self.run_bridge(status)


if __name__ == "__main__":
    unittest.main()
