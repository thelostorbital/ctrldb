# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Installed SDK contract test; fake HTTP only, no credentials or network."""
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

TARGET = dict(account="operator@example.invalid", project="example-project", region="us-central1", name="ctrldb-example-subnet", networkId="2001")
PROGRAM = Path(__file__).parent.parent / "subnet_permissions.py"

class HTTP:
    def __init__(self, fail_at=0, status=403):
        self.calls = []
        self.fail_at = fail_at
        self.status = status

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        request = json.loads(body)
        self.calls.append((uri, method, request))
        failed = len(self.calls) == self.fail_at
        response = {"error": {"code": self.status, "message": "SYNTHETIC_SECRET"}} if failed else {
            "accessTuple": request["accessTuple"], "overallAccessState": "CAN_ACCESS",
            "allowPolicyExplanation": {"allowAccessState": "ALLOW_ACCESS_STATE_GRANTED"},
            "denyPolicyExplanation": {"denyAccessState": "DENY_ACCESS_STATE_NOT_DENIED"},
            "pabPolicyExplanation": {"principalAccessBoundaryAccessState": "PAB_ACCESS_STATE_NOT_ENFORCED"}}
        return httplib2.Response({"status": str(self.status if failed else 200), "content-type": "application/json"}), json.dumps(response).encode()

class SubnetPermissionsSDKTest(unittest.TestCase):
    def run_program(self, fail_at=0, status=403):
        http = HTTP(fail_at, status)
        client = policytroubleshooter_v3beta_client.PolicytroubleshooterV3beta(get_credentials=False, http=http)
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ), mock.patch.object(sys, "argv", [str(PROGRAM), ROOT, json.dumps(TARGET)]), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            if fail_at:
                with self.assertRaises(SystemExit) as outcome:
                    runpy.run_path(str(PROGRAM), run_name="__main__", init_globals={"_ctrldb_quota": lambda project: None})
                self.assertEqual(outcome.exception.code, 1)
            else:
                runpy.run_path(str(PROGRAM), run_name="__main__", init_globals={"_ctrldb_quota": lambda project: None})
            get.assert_called_once_with("policytroubleshooter", "v3beta", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), fail_at if fail_at else 2)
        self.assertNotIn("SYNTHETIC_SECRET", stdout.getvalue() + stderr.getvalue())
        if fail_at:
            self.assertEqual(stdout.getvalue(), "")
            return
        self.assertEqual(stderr.getvalue(), "")
        output = json.loads(stdout.getvalue())
        expected = [
            ("create", "//cloudresourcemanager.googleapis.com/projects/example-project", "compute.subnetworks.create", "projects/example-project/regions/us-central1/subnetworks/ctrldb-example-subnet", "compute.subnetworks"),
            ("parent", "//compute.googleapis.com/projects/example-project/global/networks/2001", "compute.networks.updatePolicy", "projects/example-project/global/networks/2001", "compute.networks")]
        for call, (key, full, permission, name, resource_type) in zip(http.calls, expected):
            uri, method, request = call
            self.assertEqual(uri.split("?")[0], "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot")
            self.assertEqual(method, "POST")
            resource = dict(name=name, service="compute", type=resource_type)
            self.assertEqual(request, {"accessTuple": dict(principal=TARGET["account"], fullResourceName=full, permission=permission, conditionContext=dict(resource=resource))})
            self.assertEqual(output[key]["conditionContext"], dict(resource=resource))
            self.assertEqual(output[key]["decision"]["boundary"], "PAB_ACCESS_STATE_NOT_ENFORCED")

    def test_exact_future_child_and_numeric_parent(self):
        self.run_program()

    def test_failures_have_no_retry_or_partial_positive_output(self):
        for fail_at in (1, 2):
            for status in (403, 429, 500, 503):
                with self.subTest(fail_at=fail_at, status=status):
                    self.run_program(fail_at, status)

if __name__ == "__main__":
    unittest.main()
