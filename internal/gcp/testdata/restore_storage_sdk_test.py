# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline restore storage list, bounded read, create-only copy, copy bucket and grant against the installed SDK; no credentials or network."""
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

spec = importlib.util.spec_from_file_location("restore_storage", Path(__file__).parent.parent / "restore_storage.py")
program = importlib.util.module_from_spec(spec)
spec.loader.exec_module(program)

BASE = dict(account="operator@example.invalid", project="example-project", bucket="example-project-ctrldb-home", prefix="staging/")
CREATED = "2026-10-12T01:00:00.123456789Z"


def obj(name, generation="1700000000000001", size="5", bucket=BASE["bucket"]):
    return dict(bucket=bucket, name=name, size=size, crc32c="AAAAAA==", generation=generation, timeCreated=CREATED, md5Hash="x", metageneration="1")


class HTTP:
    def __init__(self, replies):
        self.calls, self.replies = [], list(replies)

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, body, headers or {}))
        status, data = self.replies.pop(0)
        if isinstance(data, bytes):
            return httplib2.Response({"status": str(status), "content-type": "application/octet-stream", "content-length": str(len(data))}), data
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), json.dumps(data).encode()


@contextlib.contextmanager
def sdk(http):
    made = []

    def get(api, version, **kwargs):
        client = storage_v1_client.StorageV1(get_credentials=False, http=http)
        made.append(client)
        return client
    with mock.patch.object(apis, "GetClientInstance", side_effect=get), mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
        yield
    assert made and all(c.num_retries == 0 for c in made)


def run(extra, replies):
    http = HTTP(replies)
    with sdk(http):
        out = json.loads(program.observe(ROOT, dict(BASE, **extra)))
    return out, http


class RestoreStorageTest(unittest.TestCase):
    def test_lists_prefix_across_pages(self):
        out, http = run(dict(kind="objects"), [(200, dict(items=[obj("staging/b")], nextPageToken="t")), (200, dict(items=[obj("staging/a")]))])
        self.assertEqual([o["name"] for o in out["objects"]], ["staging/a", "staging/b"])
        self.assertTrue(all(o["timeCreated"] == CREATED for o in out["objects"]))
        self.assertEqual(set(out["objects"][0]), {"bucket", "name", "size", "crc32c", "generation", "timeCreated"})
        self.assertEqual(parse_qs(urlparse(http.calls[0][0]).query)["prefix"], ["staging/"])

    def test_reads_exact_generation_bounded(self):
        out, http = run(dict(kind="object", name="staging/ctrldb-x.pbm.json", generation="1700000000000001"), [(200, obj("staging/ctrldb-x.pbm.json")), (200, b"hello")])
        self.assertEqual(out["content"], "aGVsbG8=")
        self.assertEqual(out["object"]["timeCreated"], CREATED)
        for uri, _, _, _ in http.calls:
            self.assertEqual(parse_qs(urlparse(uri).query)["generation"], ["1700000000000001"])
        http = HTTP([(200, obj("staging/big", size=str((1 << 20) + 1)))])
        with sdk(http), self.assertRaises(Exception):
            program.observe(ROOT, dict(BASE, kind="object", name="staging/big", generation="1700000000000001"))
        self.assertEqual(len(http.calls), 1)

    def test_copies_create_only_until_done(self):
        dest = "example-project-ctrldb-rst1a2b3c4d"
        target = dict(kind="copy", name="staging/pbmPitr/rs/c.oplog.s2", generation="1700000000000001", destination=dest)
        replies = [(200, dict(done=False, rewriteToken="tok", totalBytesRewritten="1", objectSize="5")), (200, dict(done=True, resource=obj(target["name"], generation="1800000000000002", bucket=dest)))]
        out, http = run(target, replies)
        self.assertEqual(out["copy"]["bucket"], dest)
        self.assertEqual(out["copy"]["timeCreated"], CREATED)
        for i, (uri, method, _, _) in enumerate(http.calls):
            self.assertEqual(method, "POST")
            query = parse_qs(urlparse(uri).query)
            self.assertEqual(query["ifGenerationMatch"], ["0"])
            self.assertEqual(query["sourceGeneration"], ["1700000000000001"])
            self.assertIn("/b/example-project-ctrldb-home/o/staging%2FpbmPitr%2Frs%2Fc.oplog.s2/rewriteTo/b/" + dest + "/o/", uri)
            if i:
                self.assertEqual(query["rewriteToken"], ["tok"])
        http = HTTP([(412, dict(error=dict(code=412)))])
        with sdk(http), self.assertRaises(Exception):
            program.observe(ROOT, dict(BASE, **target))
        self.assertEqual(len(http.calls), 1)

    def test_refuses_before_any_request(self):
        for bad in (dict(kind="objects", prefix="../"), dict(kind="object", name="other/x", generation="1"), dict(kind="object", name="staging/../x", generation="1"),
                    dict(kind="copy", name="staging/x", generation="1", destination=BASE["bucket"]), dict(kind="copy", name="staging/x", generation="0", destination="example-other"), dict(kind="delete")):
            with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(Exception):
                program.observe(ROOT, dict(BASE, **bad))
            get.assert_not_called()

    def test_creates_plain_bucket_and_grants_only_the_restore_identity(self):
        copy = "example-project-ctrldb-rst1a2b3c4d"
        target = dict(account=BASE["account"], project=BASE["project"], kind="bucket", bucket=copy, location="us-central1", labels={"managed-by": "ctrldb", "purpose": "restore-rehearsal"})
        http = HTTP([(200, dict(name=copy, generation="1800000000000003", location="US-CENTRAL1"))])
        with sdk(http):
            out = json.loads(program.observe(ROOT, target))
        uri, method, body, _ = http.calls[0]
        sent = json.loads(body)
        self.assertEqual((method, parse_qs(urlparse(uri).query)["project"]), ("POST", ["example-project"]))
        self.assertEqual(sent["iamConfiguration"], dict(uniformBucketLevelAccess=dict(enabled=True), publicAccessPrevention="enforced"))
        self.assertEqual(sent["softDeletePolicy"], dict(retentionDurationSeconds="0"))
        self.assertNotIn("retentionPolicy", sent)
        self.assertNotIn("versioning", sent)
        self.assertEqual(out["created"]["name"], copy)
        member = "serviceAccount:ctrldb-rst-1a2b3c4d@example-project.iam.gserviceaccount.com"
        grant = dict(account=BASE["account"], project=BASE["project"], kind="grant", bucket=copy, member=member)
        legacy = [dict(role="roles/storage.legacyBucketOwner", members=["projectOwner:example-project"])]
        http = HTTP([(200, dict(bindings=legacy, etag="CAE=", version=1)), (200, dict(bindings=legacy + [dict(role="roles/storage.objectAdmin", members=[member])], etag="CAI=", version=3))])
        with sdk(http):
            out = json.loads(program.observe(ROOT, grant))
        sent = json.loads(http.calls[1][2])
        self.assertEqual(sent["etag"], "CAE=")
        self.assertEqual(sent["bindings"][-1], dict(role="roles/storage.objectAdmin", members=[member]))
        for policy in (dict(bindings=legacy + [dict(role="roles/storage.admin", members=["user:x@example.com"])], etag="CAE="), dict(bindings=legacy)):
            http = HTTP([(200, policy)])
            with sdk(http), self.assertRaises(Exception):
                program.observe(ROOT, grant)
            self.assertEqual(len(http.calls), 1)
        for bad in (dict(target, bucket=BASE["bucket"]), dict(target, labels={"Bad": "x"}), dict(grant, member="user:x@example.com"), dict(grant, member="serviceAccount:ctrldb-rst-1a2b3c4d@other-project.iam.gserviceaccount.com")):
            with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(Exception):
                program.observe(ROOT, bad)
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
