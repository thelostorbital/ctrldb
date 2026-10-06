# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline DR copy reads and single mutations against the installed SDK; no credentials or network."""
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
from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_client
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client
from googlecloudsdk.generated_clients.apis.storagetransfer.v1 import storagetransfer_v1_client


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent.parent / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


read = load("storage_transfer_read")
write = load("storage_transfer_write")
BASE = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012")
AGENT = "serviceAccount:project-123456789012@storage-transfer-service.iam.gserviceaccount.com"
JOB = dict(name="transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f", description="CtrlDB staging independent DR mirror", projectId="example-project",
           serviceAccount="ctrldb-transfer@example-project.iam.gserviceaccount.com", status="ENABLED",
           schedule=dict(scheduleStartDate=dict(year=2026, month=10, day=6), repeatInterval="3600s"),
           transferSpec=dict(gcsDataSource=dict(bucketName="example-project-ctrldb-backup", path="staging/"), gcsDataSink=dict(bucketName="example-project-ctrldb-dr", path="staging/"),
                             transferOptions=dict(overwriteWhen="DIFFERENT", deleteObjectsUniqueInSink=True)))


class HTTP:
    def __init__(self, replies):
        self.calls, self.replies = [], list(replies)

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body) if body else None))
        status, data = self.replies.pop(0)
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), json.dumps(data).encode()


CLIENTS = {"storagetransfer": storagetransfer_v1_client.StoragetransferV1, "iam": iam_v1_client.IamV1, "storage": storage_v1_client.StorageV1}


@contextlib.contextmanager
def sdk(http):
    made = []

    def get(api, version, **kwargs):
        client = CLIENTS[api](get_credentials=False, http=http)
        made.append(client)
        return client
    with mock.patch.object(apis, "GetClientInstance", side_effect=get), mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()):
        yield
    assert made and all(c.num_retries == 0 for c in made)


class ReadTest(unittest.TestCase):
    def observe(self, extra, replies):
        http = HTTP(replies)
        with sdk(http):
            out = json.loads(read.observe(ROOT, dict(BASE, **extra)))
        return out, http

    def test_agent_policy_job_and_operation(self):
        out, http = self.observe(dict(kind="agent"), [(200, dict(accountEmail=AGENT[15:], subjectId="1"))])
        self.assertEqual(out["agent"]["accountEmail"], AGENT[15:])
        self.assertTrue(urlparse(http.calls[0][0]).path.endswith("/v1/googleServiceAccounts/example-project"))
        out, http = self.observe(dict(kind="identity-policy", name="6002000000000000000002"), [(200, dict(etag="BwXz"))])
        self.assertEqual(out["policy"], dict(etag="BwXz"))
        self.assertTrue(urlparse(http.calls[0][0]).path.endswith("/v1/projects/example-project/serviceAccounts/6002000000000000000002:getIamPolicy"))
        out, http = self.observe(dict(kind="job", name=JOB["name"]), [(200, dict(JOB, latestOperationName="transferOperations/x"))])
        self.assertEqual(out["job"]["latestOperationName"], "transferOperations/x")
        self.assertEqual(parse_qs(urlparse(http.calls[0][0]).query)["projectId"], ["example-project"])
        out, _ = self.observe(dict(kind="job", name=JOB["name"]), [(404, dict(error=dict(code=404)))])
        self.assertIsNone(out["job"])
        out, _ = self.observe(dict(kind="operation", name="transferOperations/x"), [(200, dict(name="transferOperations/x", done=True))])
        self.assertTrue(out["operation"]["done"])

    def test_paginated_projected_objects(self):
        page1 = dict(items=[dict(name="staging/b", size="2", crc32c="B==", md5Hash="x")], nextPageToken="t")
        page2 = dict(items=[dict(name="staging/a", size="1", crc32c="A==")])
        out, http = self.observe(dict(kind="objects", name="example-project-ctrldb-dr", prefix="staging/"), [(200, page1), (200, page2)])
        self.assertEqual(out["objects"], [dict(name="staging/a", size="1", crc32c="A=="), dict(name="staging/b", size="2", crc32c="B==")])
        self.assertEqual(parse_qs(urlparse(http.calls[0][0]).query)["prefix"], ["staging/"])

    def test_refusals(self):
        for extra, replies in [
            (dict(kind="objects", name="example-project-ctrldb-dr", prefix="staging/"), [(200, dict(items=[dict(name="other/a", size="1", crc32c="A==")]))]),
            (dict(kind="objects", name="example-project-ctrldb-dr", prefix="staging/"), [(200, dict(items=[], nextPageToken="t")), (200, dict(items=[], nextPageToken="t"))]),
            (dict(kind="agent"), [(200, dict(accountEmail="x", extra=True))]),
            (dict(kind="job", name=JOB["name"]), [(403, dict(error=dict(code=403)))]),
        ]:
            http = HTTP(replies)
            with self.subTest(extra=extra), sdk(http), self.assertRaises(Exception):
                read.observe(ROOT, dict(BASE, **extra))
            self.assertEqual(len(http.calls), len(replies))
        for bad in (dict(kind="job", name="transferJobs/other"), dict(kind="objects", name="b", prefix="../"), dict(kind="delete")):
            with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(Exception):
                read.observe(ROOT, dict(BASE, **bad))
            get.assert_not_called()


class WriteTest(unittest.TestCase):
    def mutate(self, target, status, reply):
        http = HTTP([(status, reply if status == 200 else dict(error=dict(code=status)))])
        with sdk(http):
            if status == 200:
                out = json.loads(write.mutate(ROOT, target))
            else:
                with self.assertRaises(Exception):
                    write.mutate(ROOT, target)
                out = None
        self.assertEqual(len(http.calls), 1)
        return out, http.calls[0]

    def test_exact_delegation_and_job(self):
        policy = dict(etag="BwXz", bindings=[dict(role="roles/iam.serviceAccountTokenCreator", members=[AGENT])])
        target = dict(account=BASE["account"], project=BASE["project"], kind="delegation", name="6002000000000000000002", requestId="11111111-2222-4333-8444-555555555555", body=dict(policy=policy))
        for status in (200, 409, 500):
            _, (uri, method, body) = self.mutate(target, status, dict(policy, etag="BwX0"))
            self.assertEqual(method, "POST")
            self.assertTrue(urlparse(uri).path.endswith("/v1/projects/example-project/serviceAccounts/6002000000000000000002:setIamPolicy"))
            self.assertEqual(body, dict(policy=policy))
        target = dict(account=BASE["account"], project=BASE["project"], kind="job", requestId="11111111-2222-4333-8444-555555555555", body=JOB)
        for status in (200, 409, 429, 503):
            _, (uri, method, body) = self.mutate(target, status, dict(JOB, creationTime="2026-10-06T21:00:00Z"))
            self.assertEqual(method, "POST")
            self.assertTrue(urlparse(uri).path.endswith("/v1/transferJobs"))
            self.assertEqual(body, JOB)

    def test_unreviewed_mutations_dispatch_nothing(self):
        broad = dict(policy=dict(etag="BwXz", bindings=[dict(role="roles/iam.serviceAccountTokenCreator", members=["user:x@example.invalid"])]))
        deleting = json.loads(json.dumps(JOB))
        deleting["transferSpec"]["transferOptions"]["deleteObjectsFromSourceAfterTransfer"] = True
        for kind, body in (("delegation", broad), ("job", deleting), ("job", dict(JOB, status="DISABLED")), ("delete", JOB)):
            target = dict(account=BASE["account"], project=BASE["project"], kind=kind, name="6002000000000000000002", requestId="r", body=body)
            with mock.patch.object(apis, "GetClientInstance") as get, self.assertRaises(Exception):
                write.mutate(ROOT, target)
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
