# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Exercise the live recovery reader through generated SDK clients offline."""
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
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client

spec = importlib.util.spec_from_file_location("growth_storage", Path(__file__).parent.parent / "disk_growth_storage.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
TARGET = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012", bucket="example-recovery", generation="123456789", createdAt="2026-10-14T01:00:00.123456789Z", prefix="staging/pbm/")
BUCKET = dict(name=TARGET["bucket"], generation=TARGET["generation"], projectNumber=TARGET["projectNumber"], metageneration="1", timeCreated=TARGET["createdAt"])


def obj(name, generation="123", **extra):
    return dict(bucket=TARGET["bucket"], name=name, generation=generation, size="10", crc32c="AAAAAA==", timeCreated="2026-10-14T02:00:00.123456789Z", **extra)


class HTTP:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def request(self, uri, method="GET", **kwargs):
        if method != "GET":
            raise AssertionError("mutation")
        self.calls.append(uri)
        status, data = self.replies.pop(0)
        raw = data if isinstance(data, str) else json.dumps(data)
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), raw.encode()


@contextlib.contextmanager
def sdk(http):
    client = storage_v1_client.StorageV1(get_credentials=False, http=http)
    with mock.patch.object(apis, "GetClientInstance", return_value=client), mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
        yield
    assert client.num_retries == 0


class GrowthStorageTest(unittest.TestCase):
    def test_live_prefix_and_bucket_bracketing(self):
        first, second = obj(TARGET["prefix"] + "b"), obj(TARGET["prefix"] + "a")
        http = HTTP([(200, BUCKET), (200, dict(items=[first], nextPageToken="page2")), (200, dict(items=[second])), (200, BUCKET)])
        with sdk(http):
            out = json.loads(reader.observe(ROOT, TARGET))
        self.assertEqual(out["schema"], "GrowthRecoveryStorageV1")
        self.assertEqual(out["objects"], [second, first])
        self.assertNotIn("softDeletedComplete", out)
        self.assertFalse(http.replies)
        for call in http.calls[1:-1]:
            query = parse_qs(urlparse(call).query)
            self.assertEqual(query["prefix"], [TARGET["prefix"]])
            self.assertEqual([v.lower() for v in query["versions"]], ["false"])
            self.assertEqual([v.lower() for v in query["softDeleted"]], ["false"])
            self.assertEqual(query["fields"], ["items(bucket,name,size,crc32c,generation,timeCreated),nextPageToken"])
        self.assertEqual(parse_qs(urlparse(http.calls[2]).query)["pageToken"], ["page2"])

    def test_twenty_thousand_objects_and_limit(self):
        pages = []
        for page in range(20):
            rows = [obj(TARGET["prefix"] + f"file-{page * 1000 + i:05d}") for i in range(1000)]
            pages.append(dict(items=rows, nextPageToken=f"page{page + 1}"))
        pages[-1].pop("nextPageToken")
        http = HTTP([(200, BUCKET)] + [(200, page) for page in pages] + [(200, BUCKET)])
        with sdk(http):
            out = json.loads(reader.observe(ROOT, TARGET))
        self.assertEqual(len(out["objects"]), 20000)
        self.assertFalse(http.replies)
        pages[-1]["items"].append(obj(TARGET["prefix"] + "one-too-many"))
        http = HTTP([(200, BUCKET)] + [(200, page) for page in pages])
        with sdk(http), self.assertRaises(ValueError):
            reader.observe(ROOT, TARGET)
        self.assertFalse(http.replies)

    def test_corrupt_scope_objects_and_pagination_refuse(self):
        item = obj(TARGET["prefix"] + "backup")
        cases = [
            [(200, dict(BUCKET, timeCreated="2026-10-14T01:00:00.123456788Z"))],
            [(200, dict(BUCKET, generation="999"))],
            [(200, dict(BUCKET, projectNumber="999999999999"))],
            [(403, dict(error=dict(code=403)))],
            [(200, BUCKET), (503, dict(error=dict(code=503)))],
            [(200, BUCKET), (200, {}), (200, dict(BUCKET, metageneration="2"))],
            [(200, BUCKET), (200, dict(items=[item, dict(item, generation="124")]))],
            [(200, BUCKET), (200, dict(nextPageToken="t")), (200, dict(nextPageToken="t"))],
            [(200, BUCKET), (200, '{"items":[],"items":[]}')],
        ]
        for changed in [dict(item, bucket="foreign-bucket"), dict(item, name="other-prefix/backup"), dict(item, timeDeleted="2026-10-14T03:00:00Z"), dict(item, softDeleteTime="2026-10-14T03:00:00Z"), dict(item, crc32c="bad"), dict(item, size="9223372036854775808"), dict(item, generation="18446744073709551616")]:
            cases.append([(200, BUCKET), (200, dict(items=[changed]))])
        for token in [False, None, 0, "x" * 4097]:
            cases.append([(200, BUCKET), (200, dict(nextPageToken=token))])
        for replies in cases:
            http = HTTP(replies)
            with self.subTest(replies=replies), sdk(http), self.assertRaises(Exception):
                reader.observe(ROOT, TARGET)
            self.assertFalse(http.replies)

    def test_invalid_target_never_constructs_client(self):
        for change in [dict(prefix=""), dict(prefix="staging/../"), dict(generation="01"), dict(extra=True)]:
            with self.subTest(change=change), mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
                reader.observe(ROOT, dict(TARGET, **change))
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
