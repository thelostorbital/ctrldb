# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline SDK request checks for the pricing catalog page. No credentials or network."""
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
from googlecloudsdk.core.credentials import creds_context_managers
from googlecloudsdk.generated_clients.apis.cloudbilling.v1 import cloudbilling_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "pricing_catalog.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
TARGET = dict(account="operator@example.invalid", project="example-project", service="services/AAAA-BBBB-CCCC", pageToken="")
# Raw provider bodies keep empty arrays and their own key order and spacing.
PAGE = '{"skus":[{"name":"services/AAAA-BBBB-CCCC/skus/DDDD-EEEE-FFFF","geoTaxonomy":{"type":"GLOBAL","regions":[]}}],"nextPageToken":"next"}'


class HTTP:
    def __init__(self, status=200, body=PAGE):
        self.status, self.body, self.calls = status, body, []

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        query = parse_qs(urlsplit(uri).query)
        assert method == "GET" and body in (None, "", b"")
        assert urlsplit(uri).netloc == "cloudbilling.googleapis.com"
        assert urlsplit(uri).path == "/v1/" + TARGET["service"] + "/skus"
        # Closed query: no time range, filter or other parameters.
        page = query.pop("pageToken", None)
        assert query == {"alt": ["json"], "currencyCode": ["USD"], "pageSize": ["5000"], "prettyPrint": ["0"]}
        if page is not None:
            query["pageToken"] = page
        self.calls.append(query)
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), self.body.encode()


class PricingCatalogTest(unittest.TestCase):
    def run_bridge(self, target=TARGET, status=200, body=PAGE, fails=False):
        http = HTTP(status, body)
        client = cloudbilling_v1_client.CloudbillingV1(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client), mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if fails:
                with self.assertRaises(Exception):
                    bridge.observe(ROOT, target)
                result = None
            else:
                result = bridge.observe(ROOT, target)
        self.assertEqual(client.num_retries, 0)
        return result, http.calls

    def test_page_body_is_returned_unchanged(self):
        result, calls = self.run_bridge()
        self.assertEqual(result, PAGE)
        self.assertNotIn("pageToken", calls[0])

    def test_page_token_is_forwarded(self):
        _, calls = self.run_bridge(dict(TARGET, pageToken="next"))
        self.assertEqual(calls[0]["pageToken"], ["next"])

    def test_refuses_non_object_or_malformed_bodies(self):
        for body in ("[]", "null", "not json", ""):
            with self.subTest(body=body):
                self.run_bridge(body=body, fails=True)

    def test_no_retry_on_errors(self):
        for status in (403, 404, 429, 500, 503):
            with self.subTest(status=status):
                _, calls = self.run_bridge(status=status, body='{"error":{"code":%d}}' % status, fails=True)
                self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
