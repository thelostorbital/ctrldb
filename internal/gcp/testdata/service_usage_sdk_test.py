# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline Service Usage reads and the single batch enable against the installed SDK; no credentials or network."""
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
from googlecloudsdk.generated_clients.apis.serviceusage.v1 import serviceusage_v1_client


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent.parent / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


read = load("service_usage_read")
enable = load("service_usage_enable")
BASE = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012")
SERVICES = ["monitoring.googleapis.com", "storagetransfer.googleapis.com"]


class HTTP:
    def __init__(self, replies):
        self.calls, self.replies = [], list(replies)

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body) if body else None))
        status, data = self.replies.pop(0)
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), json.dumps(data).encode()


@contextlib.contextmanager
def sdk(http):
    client = serviceusage_v1_client.ServiceusageV1(get_credentials=False, http=http)
    with mock.patch.object(apis, "GetClientInstance", return_value=client), mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
        yield client
    assert client.num_retries == 0


def service(name, state):
    return dict(name="projects/123456789012/services/" + name, state=state, parent="projects/123456789012")


class ServiceUsageTest(unittest.TestCase):
    def test_batch_get_states(self):
        http = HTTP([(200, dict(services=[service(SERVICES[0], "ENABLED"), service(SERVICES[1], "DISABLED")]))])
        with sdk(http):
            out = json.loads(read.observe(ROOT, dict(BASE, services=SERVICES)))
        self.assertEqual(out["states"], {SERVICES[0]: "ENABLED", SERVICES[1]: "DISABLED"})
        uri, method, _ = http.calls[0]
        self.assertEqual(method, "GET")
        self.assertTrue(urlparse(uri).path.endswith("/v1/projects/123456789012/services:batchGet"))
        self.assertEqual(parse_qs(urlparse(uri).query)["names"], ["projects/123456789012/services/" + s for s in SERVICES])

    def test_operation_state(self):
        http = HTTP([(200, dict(name="operations/acf.p2-1", done=True))])
        with sdk(http):
            out = json.loads(read.observe(ROOT, dict(BASE, operation="operations/acf.p2-1")))
        self.assertEqual((out["done"], out["failed"]), (True, False))
        http = HTTP([(200, dict(name="operations/acf.p2-1", done=True, error=dict(code=7)))])
        with sdk(http):
            self.assertTrue(json.loads(read.observe(ROOT, dict(BASE, operation="operations/acf.p2-1")))["failed"])

    def test_reads_refuse_foreign_incomplete_or_failed_replies(self):
        cases = [
            (dict(services=SERVICES), [(200, dict(services=[service(SERVICES[0], "ENABLED")]))]),
            (dict(services=SERVICES), [(200, dict(services=[service(SERVICES[0], "ENABLED"), service("compute.googleapis.com", "ENABLED")]))]),
            (dict(services=SERVICES), [(500, dict(error=dict(code=500)))]),
            (dict(operation="operations/acf.p2-1"), [(200, dict(name="operations/other"))]),
        ]
        for extra, replies in cases:
            http = HTTP(replies)
            with self.subTest(extra=extra, replies=replies), sdk(http), self.assertRaises(Exception):
                read.observe(ROOT, dict(BASE, **extra))
            self.assertEqual(len(http.calls), 1)
        for bad in (dict(services=SERVICES, operation="operations/x"), dict(services=["evil.example.com"]), dict(operation="projects/x")):
            with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
                read.observe(ROOT, dict(BASE, **bad))
            get.assert_not_called()

    def test_single_batch_enable_without_retry(self):
        for status in (200, 403, 409, 429, 500, 503):
            http = HTTP([(status, dict(name="operations/acf.p2-1") if status == 200 else dict(error=dict(code=status)))])
            with self.subTest(status=status), sdk(http):
                target = dict(BASE, requestId="11111111-2222-4333-8444-555555555555", services=SERVICES)
                if status == 200:
                    self.assertEqual(json.loads(enable.enable(ROOT, target))["name"], "operations/acf.p2-1")
                else:
                    with self.assertRaises(Exception):
                        enable.enable(ROOT, target)
            self.assertEqual(len(http.calls), 1)
            uri, method, body = http.calls[0]
            self.assertEqual(method, "POST")
            self.assertTrue(urlparse(uri).path.endswith("/v1/projects/123456789012/services:batchEnable"))
            self.assertEqual(body, dict(serviceIds=SERVICES))


if __name__ == "__main__":
    unittest.main()
