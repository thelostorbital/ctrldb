# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Offline contract check against installed SDK, using a fake HTTP transport.

Usage: python3 -I -S this_file.py /path/to/google-cloud-sdk
No credentials are loaded and no network calls are made.
"""
import base64
import email
import email.policy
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
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "deployment_lock_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

CONTENT = b'{"schema":"synthetic-sdk-transport-test"}'
TARGET = dict(account="operator@example.invalid", project="example-project", bucket="example-control",
              object="locks/staging.json", expectedGeneration=0,
              content=base64.b64encode(CONTENT).decode(), crc32c="AAAAAA==")
RESPONSE = dict(bucket=TARGET["bucket"], name=TARGET["object"], generation="1234567890123456",
                metageneration="1", size=str(len(CONTENT)), crc32c=TARGET["crc32c"],
                timeCreated="2026-09-01T00:00:00Z", contentType="application/json")


class HTTP:
    def __init__(self, status, response):
        self.connections = {}
        self.calls = []
        self.status = status
        self.response = response

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, body, headers))
        if self.status == "transport":
            raise OSError("synthetic connection loss after dispatch")
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(
            self.response if self.status == 200 else
            {"error": {"code": self.status, "message": "synthetic failure"}}).encode()


class DeploymentLockInsertSDKTest(unittest.TestCase):
    def run_bridge(self, status, generation, object_name=None, content=CONTENT):
        target = dict(TARGET, expectedGeneration=generation, object=object_name or TARGET["object"],
                      content=base64.b64encode(content).decode())
        response = dict(RESPONSE, name=target["object"], size=str(len(content)))
        http = HTTP(status, response)
        client = storage_v1_client.StorageV1(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if status == 200:
                self.assertEqual(json.loads(bridge.insert(ROOT, target)),
                                 dict(response, timeCreated="2026-09-01T00:00:00+00:00"))
            else:
                with self.assertRaises(Exception) as failure:
                    bridge.insert(ROOT, target)
                self.assertEqual(bridge.failure_diagnostic(failure.exception), {
                    "schema": "DeploymentObjectWriteFailureV1",
                    "category": "os" if status == "transport" else "http",
                    "httpStatus": 0 if status == "transport" else status,
                    "outcome": "unknown"})
            get.assert_called_once_with("storage", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1, "mutation retried")
        uri, method, body, headers = http.calls[0]
        from urllib.parse import parse_qs, urlsplit
        parsed = urlsplit(uri)
        self.assertEqual(parsed.scheme + "://" + parsed.netloc + parsed.path,
                         "https://storage.googleapis.com/upload/storage/v1/b/example-control/o")
        self.assertEqual(method, "POST")
        query = parse_qs(parsed.query)
        self.assertEqual(query["ifGenerationMatch"], [str(generation)])
        self.assertEqual(query["name"], [target["object"]])
        self.assertEqual(query["uploadType"], ["multipart"])
        self.assertEqual(set(query), {"ifGenerationMatch", "name", "uploadType", "fields", "alt"})
        content_type = next(v for k, v in headers.items() if k.lower() == "content-type")
        # Apitools uses single-quoted MIME boundaries; email expects double quotes.
        content_type = content_type.replace("'", '"')
        if isinstance(body, str):
            body = body.encode()
        message = email.message_from_bytes(("Content-Type: " + content_type + "\r\n\r\n").encode() + body,
                                           policy=email.policy.default)
        parts = list(message.iter_parts())
        self.assertEqual(len(parts), 2)
        self.assertEqual(json.loads(parts[0].get_payload(decode=True)),
                         {"contentType": "application/json", "crc32c": TARGET["crc32c"]})
        self.assertEqual(parts[1].get_payload(decode=True), content)

    def test_create_and_conditional_replace(self):
        for generation in (0, 1234567890123456, 9223372036854775807):
            with self.subTest(generation=generation):
                self.run_bridge(200, generation)
        self.assertEqual(properties.VALUES.core.account.Get(), TARGET["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), TARGET["project"])
        self.assertEqual(properties.VALUES.billing.quota_project.Get(), TARGET["project"])
        self.assertFalse(properties.VALUES.core.log_http.GetBool())
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_initial_policy_seeds_are_create_only_and_never_retried(self):
        for name, value in (
            ("manifest-approved.json", dict(schema="ctrldb.ctrlboard.dev/approved-policy/v1",
                sha256="a" * 64, approvedBy=TARGET["account"], planId="plan-1111111111111111")),
            ("cost-ceiling.json", dict(schema="ctrldb.ctrlboard.dev/cost-ceiling/v1",
                environment="staging", ceilingMicros=300000000, estimatedRunMicros=123,
                currency="USD", approvedBy=TARGET["account"], planId="plan-1111111111111111")),
        ):
            content = json.dumps(value, separators=(",", ":")).encode()
            for status in (200, 403, 412, 500, "transport"):
                with self.subTest(name=name, status=status):
                    self.run_bridge(status, 0, "policy/staging/" + name, content)

    def test_audit_owner_uses_generation_zero_and_preserves_payload(self):
        # Transport contract only; this cannot fabricate controller custody or
        # establish deployment spending/cleanup admission.
        content = json.dumps(dict(Schema="DeploymentAuditOwnerIntentV1",
                                  ParticipantID="1" * 32), separators=(",", ":")).encode()
        for status in (200, 403, 409, 412, 429, 500, 503, "transport"):
            with self.subTest(status=status):
                self.run_bridge(status, 0,
                                "operations/staging/op-1111111111111111/deployment/owner.json",
                                content)

    def test_no_retry_on_precondition_permission_or_transient_failure(self):
        for status in (403, 404, 409, 412, 429, 500, 503, "transport"):
            with self.subTest(status=status):
                self.run_bridge(status, 1234567890123456)


if __name__ == "__main__":
    unittest.main()
