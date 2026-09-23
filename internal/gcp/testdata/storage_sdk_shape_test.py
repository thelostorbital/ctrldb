# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Offline Storage SDK request-shape check; no credentials or network access.

Usage: python3 -I -S this_file.py /path/to/google-cloud-sdk
"""

import json
import sys
import unittest
from urllib.parse import parse_qs, urlsplit

ROOT = sys.argv.pop(1)
sys.path[:0] = [ROOT + "/lib/third_party", ROOT + "/lib"]

import httplib2
from googlecloudsdk.core import properties
from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
from googlecloudsdk.api_lib.util import apis
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_client
from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m


class HTTP:
    def __init__(self):
        self.calls = []

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body) if body else None))
        response = {
            "name": "ctrldb-example-control", "location": "US-CENTRAL1",
            "generation": "1710000000000000001", "metageneration": "1",
            "timeCreated": "2026-09-23T00:00:00Z", "storageClass": "STANDARD",
            "iamConfiguration": {"publicAccessPrevention": "enforced",
                                 "uniformBucketLevelAccess": {"enabled": True}},
            "versioning": {"enabled": True},
            "softDeletePolicy": {"retentionDurationSeconds": "2592000"},
        }
        return httplib2.Response({"status": "200", "content-type": "application/json"}), json.dumps(response).encode()


class StorageRequestShape(unittest.TestCase):
    def setUp(self):
        self.http = HTTP()
        self.client = storage_v1_client.StorageV1(get_credentials=False, http=self.http)
        self.client.num_retries = 0

    def test_insert_fields_and_no_retry(self):
        bucket = m.Bucket(
            name="ctrldb-example-control", location="us-central1", storageClass="STANDARD",
            iamConfiguration=m.Bucket.IamConfigurationValue(
                publicAccessPrevention="enforced",
                uniformBucketLevelAccess=m.Bucket.IamConfigurationValue.UniformBucketLevelAccessValue(enabled=True)),
            softDeletePolicy=m.Bucket.SoftDeletePolicyValue(retentionDurationSeconds=2592000),
        )
        bucket.labels = m.Bucket.LabelsValue(additionalProperties=[
            m.Bucket.LabelsValue.AdditionalProperty(key="ctrldb-operation", value="op-0123456789abcdef")])
        result = self.client.buckets.Insert(
            m.StorageBucketsInsertRequest(project="example-project", bucket=bucket),
            global_params=m.StandardQueryParameters(
                fields="name,location,generation,metageneration,timeCreated,storageClass,iamConfiguration,versioning,softDeletePolicy"))
        self.assertEqual(self.client.num_retries, 0)
        self.assertEqual(str(result.generation), "1710000000000000001")
        self.assertEqual(str(result.metageneration), "1")
        self.assertTrue(result.iamConfiguration.uniformBucketLevelAccess.enabled)
        self.assertEqual(result.iamConfiguration.publicAccessPrevention, "enforced")
        self.assertEqual(str(result.softDeletePolicy.retentionDurationSeconds), "2592000")
        uri, method, body = self.http.calls[0]
        self.assertEqual((method, urlsplit(uri).path),
                         ("POST", "/storage/v1/b"))
        self.assertEqual(parse_qs(urlsplit(uri).query)["project"], ["example-project"])
        self.assertEqual(body["name"], "ctrldb-example-control")
        self.assertTrue(body["iamConfiguration"]["uniformBucketLevelAccess"]["enabled"])
        self.assertEqual(body["iamConfiguration"]["publicAccessPrevention"], "enforced")
        self.assertEqual(body["softDeletePolicy"]["retentionDurationSeconds"], "2592000")

    def test_retention_requests_carry_metageneration(self):
        self.client.buckets.Patch(m.StorageBucketsPatchRequest(
            bucket="ctrldb-example-audit", ifMetagenerationMatch=4,
            bucketResource=m.Bucket(retentionPolicy=m.Bucket.RetentionPolicyValue(retentionPeriod=31536000))))
        self.client.buckets.LockRetentionPolicy(m.StorageBucketsLockRetentionPolicyRequest(
            bucket="ctrldb-example-audit", ifMetagenerationMatch=5))
        self.assertEqual(len(self.http.calls), 2)
        self.assertEqual(urlsplit(self.http.calls[0][0]).path, "/storage/v1/b/ctrldb-example-audit")
        self.assertEqual(urlsplit(self.http.calls[1][0]).path,
                         "/storage/v1/b/ctrldb-example-audit/lockRetentionPolicy")
        self.assertEqual(parse_qs(urlsplit(self.http.calls[0][0]).query)["ifMetagenerationMatch"], ["4"])
        self.assertEqual(parse_qs(urlsplit(self.http.calls[1][0]).query)["ifMetagenerationMatch"], ["5"])
        self.assertEqual(self.http.calls[0][2]["retentionPolicy"]["retentionPeriod"], "31536000")

    def test_required_security_properties_exist(self):
        self.assertIsNotNone(properties.VALUES.auth.impersonate_service_account)
        self.assertIsNotNone(properties.VALUES.auth.credential_file_override)
        self.assertIsNotNone(properties.VALUES.auth.access_token_file)
        self.assertIsNotNone(properties.VALUES.auth.authorization_token_file)
        self.assertIsNotNone(properties.VALUES.api_endpoint_overrides.storage)
        self.assertIsNotNone(CredentialProvidersManager)
        self.assertIsNotNone(apis.GetClientInstance)


if __name__ == "__main__":
    unittest.main()
