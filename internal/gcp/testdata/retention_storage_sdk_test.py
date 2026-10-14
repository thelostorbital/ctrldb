# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Retention reads against generated SDK clients with offline HTTP; no credentials."""
import contextlib
import copy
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
spec = importlib.util.spec_from_file_location("retention_storage", Path(__file__).parent.parent / "retention_storage.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
TARGET = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012", bucket="example-retention", generation="123456789", createdAt="2026-10-14T01:00:00.123456789Z")
BUCKET = dict(name=TARGET["bucket"], generation=TARGET["generation"], projectNumber=TARGET["projectNumber"], metageneration="1", timeCreated=TARGET["createdAt"], location="US-CENTRAL1", storageClass="STANDARD", versioning=dict(enabled=True), softDeletePolicy=dict(retentionDurationSeconds="604800"))


def obj(name, generation="123", **extra):
    return dict(bucket=TARGET["bucket"], name=name, generation=generation, metageneration="1", size="10", crc32c="AAAAAA==", timeCreated="2026-10-14T02:00:00Z", storageClass="STANDARD", **extra)


class HTTP:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def request(self, uri, method="GET", **kwargs):
        if method != "GET":
            raise AssertionError("mutation")
        self.calls.append((uri, method))
        status, data = self.replies.pop(0)
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), json.dumps(data).encode()


@contextlib.contextmanager
def sdk(http):
    client = storage_v1_client.StorageV1(get_credentials=False, http=http)
    with mock.patch.object(apis, "GetClientInstance", return_value=client), mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
        yield
    assert client.num_retries == 0


class RetentionStorageTest(unittest.TestCase):
    def test_versions_soft_deleted_holds_and_pagination(self):
        live = obj("staging/backup", temporaryHold=True)
        old = obj("staging/backup", "122", timeDeleted="2026-10-14T03:00:00Z")
        soft = obj("staging/deleted", "121", softDeleteTime="2026-10-14T03:00:00Z", hardDeleteTime="2026-10-21T03:00:00Z")
        http = HTTP([(200, BUCKET), (200, dict(items=[live], nextPageToken="t")), (200, dict(items=[old])), (200, dict(items=[soft])), (200, BUCKET)])
        with sdk(http):
            out = json.loads(reader.observe(ROOT, TARGET))
        self.assertEqual([o["generation"] for o in out["objects"]], ["122", "123", "121"])
        self.assertTrue(out["objects"][1]["temporaryHold"])
        self.assertTrue(out["softDeletedComplete"])
        self.assertFalse(http.replies)
        queries = [parse_qs(urlparse(call[0]).query) for call in http.calls]
        self.assertEqual([v.lower() for v in queries[1]["versions"]], ["true"])
        self.assertEqual([v.lower() for v in queries[3]["softDeleted"]], ["true"])
        self.assertEqual([v.lower() for v in queries[3]["versions"]], ["false"])
        self.assertNotIn("prefix", queries[1])
        self.assertEqual(queries[2]["pageToken"], ["t"])

    def test_disabled_soft_delete_reports_unknown(self):
        bucket = dict(BUCKET, softDeletePolicy=dict(retentionDurationSeconds="0"))
        http = HTTP([(200, bucket), (200, {}), (200, bucket)])
        with sdk(http):
            out = json.loads(reader.observe(ROOT, TARGET))
        self.assertFalse(out["softDeletedComplete"])
        self.assertEqual(len(http.calls), 3)

    def test_required_soft_listing_does_not_infer_zero_from_disabled_policy(self):
        target = dict(TARGET, requireSoftDeleted=True)
        bucket = dict(BUCKET, softDeletePolicy=dict(retentionDurationSeconds="0"))
        soft = obj("old/deleted", softDeleteTime="2026-10-14T03:00:00Z", hardDeleteTime="2026-10-21T03:00:00Z")
        http = HTTP([(200, bucket), (200, {}), (200, dict(items=[soft])), (200, bucket)])
        with sdk(http):
            out = json.loads(reader.observe(ROOT, target))
        self.assertTrue(out["softDeletedComplete"])
        self.assertTrue(out["requireSoftDeleted"])
        self.assertEqual(len(out["objects"]), 1)
        query = parse_qs(urlparse(http.calls[2][0]).query)
        self.assertEqual([v.lower() for v in query["softDeleted"]], ["true"])
        self.assertFalse(http.replies)
        for status in (400, 403, 503):
            http = HTTP([(200, bucket), (200, {}), (status, dict(error=dict(code=status)))])
            with self.subTest(status=status), sdk(http), self.assertRaises(Exception):
                reader.observe(ROOT, target)
            self.assertFalse(http.replies)
        for invalid in (False, 1, "true", None):
            with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
                reader.observe(ROOT, dict(TARGET, requireSoftDeleted=invalid))
            get.assert_not_called()

    def test_identity_nanoseconds_permissions_and_drift_refuse(self):
        foreign = dict(BUCKET, timeCreated="2026-10-14T01:00:00.123456788Z")
        changed = dict(BUCKET, metageneration="2")
        cases = [[(200, foreign)], [(403, dict(error=dict(code=403)))], [(200, BUCKET), (503, dict(error=dict(code=503)))], [(200, BUCKET), (200, {}), (200, {}), (200, changed)]]
        for replies in cases:
            http = HTTP(replies)
            with self.subTest(replies=replies), sdk(http), self.assertRaises(Exception):
                reader.observe(ROOT, TARGET)
            self.assertFalse(http.replies)

    def test_duplicate_foreign_and_pagination_refuse(self):
        item = obj("staging/backup")
        foreign = dict(item, bucket="other-bucket")
        for pages in [[dict(items=[item, item])], [dict(items=[foreign])], [dict(nextPageToken="t"), dict(nextPageToken="t")]]:
            http = HTTP([(200, BUCKET)] + [(200, page) for page in pages])
            with self.subTest(pages=pages), sdk(http), self.assertRaises(Exception):
                reader.observe(ROOT, TARGET)
            self.assertFalse(http.replies)

    def test_bad_target_never_constructs_client(self):
        with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(ValueError):
            reader.observe(ROOT, dict(TARGET, generation="01"))
        get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
