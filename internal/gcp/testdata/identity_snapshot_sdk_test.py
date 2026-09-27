# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Installed generated-client contract; synthetic HTTP, no credentials."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest import mock
ROOT = sys.argv.pop(1)
sys.path[:0] = [ROOT + "/lib/third_party", ROOT + "/lib"]
import httplib2
from googlecloudsdk.api_lib.util import apis
from googlecloudsdk.core import properties
from googlecloudsdk.core.credentials import store, creds_context_managers
from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v1 import cloudresourcemanager_v1_client
from googlecloudsdk.generated_clients.apis.iam.v2 import iam_v2_client
PROGRAM = Path(__file__).parent.parent / "identity_snapshot.py"
class HTTP:
    def __init__(self, fault):
        self.fault, self.calls = fault, []
    def request(self, uri, method="GET", **kwargs):
        self.calls.append((uri, method))
        if self.fault == "denied" or (self.fault == "policy denied" and "iam.googleapis.com" in uri):
            return httplib2.Response({"status":"403", "content-type":"application/json"}), b'{"error":{"code":403,"message":"SYNTHETIC_SECRET"}}'
        response = {"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}
        if "iam.googleapis.com" in uri:
            response = {"name":"policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/example-guard","uid":"original-policy-uid","kind":"DenyPolicy","etag":"YWJj"}
        if self.fault == "wrong guard project":
            response["projectNumber"] = "987654321"
        if self.fault == "missing":
            del response["projectNumber"]
        return httplib2.Response({"status":"200", "content-type":"application/json"}), json.dumps(response).encode()
class IdentitySDKTest(unittest.TestCase):
    def test_requests_and_refusals(self):
        for fault in ("none", "denied", "missing", "foreign account", "impersonation"):
            with self.subTest(fault=fault):
                properties.VALUES.auth.impersonate_service_account.Set("foreign@example.invalid" if fault == "impersonation" else "")
                http = HTTP(fault)
                client = cloudresourcemanager_v1_client.CloudresourcemanagerV1(get_credentials=False, http=http)
                account = SimpleNamespace(account="foreign@example.invalid" if fault == "foreign account" else "operator@example.invalid", universe_domain="googleapis.com")
                stdout, stderr = io.StringIO(), io.StringIO()
                args = [str(PROGRAM), ROOT, json.dumps({"account":"operator@example.invalid","project":"example-project"})]
                with mock.patch.object(apis,"GetClientInstance",return_value=client) as get, mock.patch.object(store,"AllAccountsWithUniverseDomains",return_value=[account]), mock.patch.object(creds_context_managers,"CredentialProvidersManager",return_value=contextlib.nullcontext()), mock.patch.object(sys,"argv",args), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    if fault == "none":
                        runpy.run_path(str(PROGRAM),run_name="__main__")
                    else:
                        with self.assertRaises(SystemExit) as result:
                            runpy.run_path(str(PROGRAM),run_name="__main__")
                        self.assertEqual(result.exception.code,1)
                self.assertNotIn("SYNTHETIC_SECRET",stdout.getvalue()+stderr.getvalue())
                if fault in ("foreign account","impersonation"):
                    self.assertEqual(http.calls,[])
                    get.assert_not_called()
                else:
                    get.assert_called_once_with("cloudresourcemanager","v1",http_timeout_sec=30,skip_activation_prompt=True)
                    self.assertEqual(client.num_retries,0)
                    self.assertEqual(http.calls,[("https://cloudresourcemanager.googleapis.com/v1/projects/example-project?alt=json","GET")])
                if fault != "none":
                    self.assertEqual(stdout.getvalue(),"")
                else:
                    result=json.loads(stdout.getvalue())
                    self.assertEqual(result["project"]["projectNumber"],"123456789")
                    self.assertEqual(result["accounts"],[{"account":"operator@example.invalid"}])
        properties.VALUES.auth.impersonate_service_account.Set("")
    def test_guarded_snapshot(self):
        for fault in ("none", "policy denied", "wrong guard project"):
            with self.subTest(fault=fault):
                properties.VALUES.auth.impersonate_service_account.Set("")
                http = HTTP(fault)
                crm = cloudresourcemanager_v1_client.CloudresourcemanagerV1(get_credentials=False,http=http)
                iam = iam_v2_client.IamV2(get_credentials=False,http=http)
                def factory(api, version, **kwargs):
                    self.assertEqual(kwargs,{"http_timeout_sec":30,"skip_activation_prompt":True})
                    self.assertIn((api,version),(("cloudresourcemanager","v1"),("iam","v2")))
                    return crm if api == "cloudresourcemanager" else iam
                account = SimpleNamespace(account="operator@example.invalid",universe_domain="googleapis.com")
                target = {"account":"operator@example.invalid","project":"example-project","guard":{"projectNumber":"123456789","policyId":"example-guard"}}
                stdout,stderr=io.StringIO(),io.StringIO()
                with mock.patch.object(apis,"GetClientInstance",side_effect=factory),mock.patch.object(store,"AllAccountsWithUniverseDomains",return_value=[account]),mock.patch.object(creds_context_managers,"CredentialProvidersManager",return_value=contextlib.nullcontext()),mock.patch.object(sys,"argv",[str(PROGRAM),ROOT,json.dumps(target)]),contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                    if fault == "none":
                        runpy.run_path(str(PROGRAM),run_name="__main__")
                    else:
                        with self.assertRaises(SystemExit) as result:
                            runpy.run_path(str(PROGRAM),run_name="__main__")
                        self.assertEqual(result.exception.code,1)
                self.assertNotIn("SYNTHETIC_SECRET",stdout.getvalue()+stderr.getvalue())
                self.assertEqual(crm.num_retries,0)
                self.assertEqual(len(http.calls),1 if fault == "wrong guard project" else 2)
                if fault != "wrong guard project":
                    self.assertEqual(iam.num_retries,0)
                    # The attachment point is encoded within the resource name; the SDK
                    # URL-encodes that name again, as surface/iam/policies/get.py does.
                    self.assertEqual(http.calls[1],("https://iam.googleapis.com/v2/policies/cloudresourcemanager.googleapis.com%252Fprojects%252F123456789/denypolicies/example-guard?alt=json","GET"))
                if fault == "none":
                    result=json.loads(stdout.getvalue())
                    self.assertEqual(result["guard"]["uid"],"original-policy-uid")
                    self.assertEqual(result["identity"]["project"]["projectNumber"],"123456789")
                else:
                    self.assertEqual(stdout.getvalue(),"")
if __name__ == "__main__":
    unittest.main()
