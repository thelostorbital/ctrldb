# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Generated SDK request/atomic-output tests; synthetic HTTP, no credentials."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import sys
import unittest
from unittest import mock
ROOT = sys.argv.pop(1)
sys.path[:0] = [ROOT + "/lib/third_party", ROOT + "/lib"]
import httplib2
from googlecloudsdk.api_lib.util import apis
from googlecloudsdk.core.credentials import creds_context_managers
from googlecloudsdk.generated_clients.apis.policytroubleshooter.v3beta import policytroubleshooter_v3beta_client
PROGRAM = Path(__file__).parent.parent / "iam_context_batch.py"
class HTTP:
    def __init__(self, fault):
        self.calls = []
        self.fault = fault
    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        request = json.loads(body)
        self.calls.append((uri, method, request))
        if self.fault == "second failure" and len(self.calls) == 2:
            return httplib2.Response({"status": "403", "content-type": "application/json"}), b'{"error":{"code":403,"message":"SYNTHETIC_SECRET"}}'
        result = {"accessTuple": request["accessTuple"], "overallAccessState": "CAN_ACCESS", "allowPolicyExplanation": {"allowAccessState": "ALLOW_ACCESS_STATE_GRANTED"}, "denyPolicyExplanation": {"denyAccessState": "DENY_ACCESS_STATE_NOT_DENIED"}, "pabPolicyExplanation": {"principalAccessBoundaryAccessState": "PAB_ACCESS_STATE_NOT_ENFORCED"}}
        if self.fault == "second missing boundary" and len(self.calls) == 2:
            del result["pabPolicyExplanation"]
        return httplib2.Response({"status": "200", "content-type": "application/json"}), json.dumps(result).encode()
class BatchSDKTest(unittest.TestCase):
    def test_exact_requests_and_no_partial_output(self):
        bucket = "projects/_/buckets/example-control"
        probes = [dict(principal="operator@example.invalid", permission=p, fullResourceName="//storage.googleapis.com/" + bucket, resourceName=bucket + "/objects/locks/example.json", resourceService="storage.googleapis.com", resourceType="storage.googleapis.com/Object") for p in ("storage.objects.get", "storage.objects.create", "storage.objects.delete")]
        for fault in ("none", "second failure", "second missing boundary", "empty", "oversize"):
            with self.subTest(fault=fault):
                selected = [] if fault == "empty" else probes * 6 if fault == "oversize" else probes
                target = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789", probes=selected)
                http = HTTP(fault)
                client = policytroubleshooter_v3beta_client.PolicytroubleshooterV3beta(get_credentials=False, http=http)
                stdout, stderr = io.StringIO(), io.StringIO()
                with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()), mock.patch.object(sys, "argv", [str(PROGRAM), ROOT, json.dumps(target)]), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    if fault == "none":
                        runpy.run_path(str(PROGRAM), run_name="__main__", init_globals={"_ctrldb_quota": lambda project: None})
                    else:
                        with self.assertRaises(SystemExit) as outcome:
                            runpy.run_path(str(PROGRAM), run_name="__main__", init_globals={"_ctrldb_quota": lambda project: None})
                        self.assertEqual(outcome.exception.code, 1)
                    get.assert_called_once_with("policytroubleshooter", "v3beta", http_timeout_sec=30, skip_activation_prompt=True)
                self.assertEqual(client.num_retries, 0)
                self.assertNotIn("SYNTHETIC_SECRET", stdout.getvalue() + stderr.getvalue())
                self.assertEqual(len(http.calls), 3 if fault == "none" else 0 if fault in ("empty", "oversize") else 2)
                if fault != "none":
                    diagnostic = json.loads(stderr.getvalue().splitlines()[-1])
                    expected = ({"stage": "request", "category": "http", "httpStatus": 403}
                                if fault == "second failure" else
                                {"stage": "response", "category": "missing-field", "httpStatus": None}
                                if fault == "second missing boundary" else
                                {"stage": "setup", "category": "unavailable", "httpStatus": None})
                    self.assertEqual(diagnostic, expected)
                    self.assertEqual(stdout.getvalue(), "")
                    continue
                rows = json.loads(stdout.getvalue())
                self.assertEqual(len(rows), len(probes))
                for index, (uri, method, request) in enumerate(http.calls):
                    self.assertEqual(uri.split("?")[0], "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot")
                    self.assertEqual(method, "POST")
                    probe = probes[index]
                    self.assertEqual(request["accessTuple"], dict(principal=probe["principal"], fullResourceName=probe["fullResourceName"], permission=probe["permission"], conditionContext={"resource": {"name": probe["resourceName"], "service": probe["resourceService"], "type": probe["resourceType"]}}))
                    self.assertEqual(rows[index]["decision"]["accessTuple"]["permission"], probe["permission"])
if __name__ == "__main__":
    unittest.main()
