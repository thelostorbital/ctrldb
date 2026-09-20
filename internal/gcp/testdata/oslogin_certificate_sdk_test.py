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
from googlecloudsdk.generated_clients.apis.oslogin.v1beta import oslogin_v1beta_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "oslogin_certificate.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

TARGET = dict(account="operator@example.invalid", project="example-project", region="us-central1",
              zone="us-central1-a", instanceId="1234567890123456789",
              serviceAccount="example-node@example-project.iam.gserviceaccount.com", publicKey="synthetic-public-key")


class HTTP:
    def __init__(self, status):
        self.calls = []
        self.status = status

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(
            {"signedSshPublicKey": "synthetic-certificate"} if self.status == 200 else
            {"error": {"code": self.status, "message": "synthetic failure"}}).encode()


class CertificateBridgeSDKTest(unittest.TestCase):
    def run_bridge(self, status):
        http = HTTP(status)
        client = oslogin_v1beta_client.OsloginV1beta(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if status == 200:
                self.assertEqual(bridge.sign(ROOT, TARGET), {"signedSshPublicKey": "synthetic-certificate"})
            else:
                with self.assertRaises(Exception):
                    bridge.sign(ROOT, TARGET)
            get.assert_called_once_with("oslogin", "v1beta", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, body = http.calls[0]
        self.assertEqual(uri.split("?")[0], "https://oslogin.googleapis.com/v1beta/projects/example-project/locations/us-central1:signSshPublicKey")
        self.assertEqual(method, "POST")
        self.assertEqual(body, dict(sshPublicKey=TARGET["publicKey"], serviceAccount=TARGET["serviceAccount"],
                                   computeInstance="projects/example-project/zones/us-central1-a/instances/1234567890123456789"))

    def test_success_exact_regional_request(self):
        self.run_bridge(200)
        self.assertEqual(properties.VALUES.core.account.Get(), TARGET["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), TARGET["project"])
        self.assertEqual(properties.VALUES.api_endpoint_overrides.oslogin.Get(), "https://oslogin.googleapis.com/")
        self.assertFalse(properties.VALUES.core.log_http.GetBool())
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_no_retry_on_denied_throttled_or_server_error(self):
        for status in (403, 429, 500, 503):
            with self.subTest(status=status):
                self.run_bridge(status)


if __name__ == "__main__":
    unittest.main()
