# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline SDK request/pagination checks. No credentials or network."""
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
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "bucket_name_inventory.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
TARGET = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012", name="example-audit")
ITEM = dict(name=TARGET["name"], projectNumber=TARGET["projectNumber"], generation="1700000000000000001")


class HTTP:
    def __init__(self, pages, status=200):
        self.pages, self.status, self.calls = pages, status, []

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        query = parse_qs(urlsplit(uri).query)
        assert method == "GET" and body in (None, "", b"")
        assert urlsplit(uri).path == "/storage/v1/b"
        assert query["project"] == [TARGET["project"]]
        assert query["prefix"] == [TARGET["name"]]
        assert query["returnPartialSuccess"] == ["False"]
        assert query["maxResults"] == ["100"]
        assert query["fields"] == ["items(name,generation,projectNumber),nextPageToken,unreachable"]
        self.calls.append(query)
        page = self.pages.pop(0) if self.status == 200 else {"error": {"code": self.status, "message": "synthetic"}}
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(page).encode()


class InventoryTest(unittest.TestCase):
    def run_bridge(self, pages, status=200, fails=False):
        http = HTTP(pages, status)
        client = storage_v1_client.StorageV1(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client), mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if fails:
                with self.assertRaises(Exception if status != 200 else ValueError):
                    bridge.observe(ROOT, TARGET)
                result = None
            else:
                result = json.loads(bridge.observe(ROOT, TARGET))
        self.assertEqual(client.num_retries, 0)
        return result, http.calls

    def test_empty_is_success_only_after_both_lists(self):
        result, calls = self.run_bridge([{}, {}])
        self.assertEqual(result, dict(TARGET, schema="BucketNameInventoryV1", live=[], softDeleted=[]))
        self.assertEqual([c["softDeleted"] for c in calls], [["False"], ["True"]])

    def test_empty_page_continues_and_preserves_incarnations(self):
        result, calls = self.run_bridge([
            {"nextPageToken": "live-next"}, {"items": [ITEM]},
            {"nextPageToken": "soft-next"}, {"items": [dict(ITEM, generation="1700000000000000002")]}
        ])
        self.assertEqual(result["live"], [ITEM])
        self.assertEqual(result["softDeleted"][0]["generation"], "1700000000000000002")
        self.assertEqual(calls[1]["pageToken"], ["live-next"])
        self.assertEqual(calls[3]["pageToken"], ["soft-next"])

    def test_prefix_neighbors_are_not_exact_matches(self):
        result, _ = self.run_bridge([{"items": [dict(ITEM, name=TARGET["name"] + "-other")]}, {}])
        self.assertEqual(result["live"], [])

    def test_refuses_incomplete_ambiguous_or_foreign_pages(self):
        for pages in (
            [{"nextPageToken": "loop"}, {"nextPageToken": "loop"}],
            [{"items": [ITEM, ITEM]}],
            [{"items": [dict(ITEM, projectNumber="999999999999")]}],
            [{"items": [dict(ITEM, name="foreign-bucket")]}],
            [{"items": [{"name": TARGET["name"]}]}],
            [{"unreachable": ["example-audit"]}],
            [{"items": [dict(ITEM, generation="0")]}],
            [{"nextPageToken": str(n)} for n in range(100)],
        ):
            with self.subTest(pages=pages[:1]):
                self.run_bridge(pages, fails=True)

    def test_no_retry_on_errors(self):
        for status in (403, 429, 500, 503):
            _, calls = self.run_bridge([], status=status, fails=True)
            self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
