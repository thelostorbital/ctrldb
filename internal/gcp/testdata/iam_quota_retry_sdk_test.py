# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Quota retry contracts through the real SDK serializer; no network or credentials."""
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

PROGRAMS = Path(__file__).parent.parent
PROBES = [dict(principal="operator@example.invalid", permission=permission,
               fullResourceName="//storage.googleapis.com/projects/_/buckets/example-control",
               resourceName="projects/_/buckets/example-control/objects/example",
               resourceService="storage.googleapis.com", resourceType="storage.googleapis.com/Object")
          for permission in ("storage.objects.get", "storage.objects.create", "storage.objects.delete")]


class HTTP:
    def __init__(self, statuses, retry_after=None, deny=False, fault=None):
        self.statuses = iter(statuses)
        self.retry_after = retry_after
        self.calls = []
        self.deny = deny
        self.fault = fault

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        request = json.loads(body)
        self.calls.append((uri, method, request))
        status = next(self.statuses)  # Unexpected extra attempts fail the test.
        response = {"error": {"code": status, "message": "SYNTHETIC_SECRET"}}
        if status == 200:
            response = {"accessTuple": request["accessTuple"], "overallAccessState": "CAN_ACCESS",
                        "allowPolicyExplanation": {"allowAccessState": "ALLOW_ACCESS_STATE_GRANTED"},
                        "denyPolicyExplanation": {"denyAccessState": "DENY_ACCESS_STATE_NOT_DENIED"},
                        "pabPolicyExplanation": {"principalAccessBoundaryAccessState": "PAB_ACCESS_STATE_NOT_ENFORCED"}}
        if status == 200 and self.deny:
            policy = {"name": "policies/example-deny", "uid": "example-policy-uid", "etag": "example-etag",
                      "rules": [{"denyRule": {"deniedPermissions": ["storage.googleapis.com/objects.delete"]}},
                                {"denyRule": {"deniedPermissions": ["storage.googleapis.com/objects.get"]}}]}
            rule = {"denyAccessState": "DENY_ACCESS_STATE_DENIED",
                    "combinedDeniedPermission": {"permissionMatchingState": "PERMISSION_PATTERN_MATCHED"},
                    "combinedDeniedPrincipal": {"membership": "MEMBERSHIP_MATCHED"},
                    "combinedExceptionPermission": {"permissionMatchingState": "PERMISSION_PATTERN_NOT_MATCHED"},
                    "combinedExceptionPrincipal": {"membership": "MEMBERSHIP_NOT_MATCHED"},
                    "condition": {"expression": "true"}, "conditionExplanation": {"value": True}}
            response["overallAccessState"] = "CANNOT_ACCESS"
            response["denyPolicyExplanation"] = {
                "denyAccessState": "DENY_ACCESS_STATE_DENIED", "permissionDeniable": True,
                "explainedResources": [{"fullResourceName": "//cloudresourcemanager.googleapis.com/projects/123456789",
                                        "explainedPolicies": [{"policy": policy, "ruleExplanations": [rule, rule],
                                                               "denyAccessState": "DENY_ACCESS_STATE_DENIED"}]}]}
            if self.fault == "missing policy":
                policy["name"] = "policies/other"
            elif self.fault == "ambiguous permission":
                policy["rules"][0] = policy["rules"][1]
            elif self.fault == "missing boundary":
                del response["pabPolicyExplanation"]
        headers = {"status": str(status), "content-type": "application/json"}
        if status == 429 and self.retry_after is not None:
            headers["retry-after"] = self.retry_after
        return httplib2.Response(headers), json.dumps(response).encode()


class QuotaRetrySDKTest(unittest.TestCase):
    def run_case(self, batch, statuses, success, sleeps, permissions, interrupt=False, retry_after=None, fault=None, permit_failure=False):
        deny = batch == "deny"
        batch = batch is True
        program = PROGRAMS / ("backup_deny_access.py" if deny else "iam_context_batch.py" if batch else "iam_context.py")
        target = dict(account="operator@example.invalid", project="example-project")
        target.update({"probes": PROBES} if batch else {"probe": PROBES[0]})
        if deny:
            target.update(projectNumber="123456789", policyName="policies/example-deny")
        http = HTTP(statuses, retry_after, deny, fault)
        client = policytroubleshooter_v3beta_client.PolicytroubleshooterV3beta(get_credentials=False, http=http)
        stdout, stderr = io.StringIO(), io.StringIO()
        permits = mock.Mock(side_effect=RuntimeError("SYNTHETIC_SECRET") if permit_failure else None)
        with mock.patch.object(apis, "GetClientInstance", return_value=client), \
                mock.patch.object(creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()), \
                mock.patch.object(sys, "argv", [str(program), ROOT, json.dumps(target)]), \
                mock.patch("time.sleep", side_effect=InterruptedError if interrupt else None) as sleep, \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            if success:
                runpy.run_path(str(program), run_name="__main__", init_globals={"_ctrldb_quota": permits})
            else:
                with self.assertRaises(SystemExit) as outcome:
                    runpy.run_path(str(program), run_name="__main__", init_globals={"_ctrldb_quota": permits})
                self.assertEqual(outcome.exception.code, 1)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(sleep.call_args_list, [mock.call(n) for n in sleeps])
        self.assertEqual(len(http.calls), len(statuses))
        self.assertEqual(permits.call_args_list, [mock.call("example-project")] * (len(http.calls) + int(permit_failure)))
        self.assertNotIn("SYNTHETIC_SECRET", stdout.getvalue() + stderr.getvalue())
        for (uri, method, request), index in zip(http.calls, permissions, strict=True):
            self.assertEqual(uri.split("?")[0], "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot")
            self.assertEqual(method, "POST")
            probe = PROBES[index]
            self.assertEqual(request["accessTuple"], dict(
                principal=probe["principal"], fullResourceName=probe["fullResourceName"], permission=probe["permission"],
                conditionContext={"resource": {"name": probe["resourceName"], "service": probe["resourceService"], "type": probe["resourceType"]}}))
        if success:
            result = json.loads(stdout.getvalue())
            self.assertEqual(stderr.getvalue(), "")
            if deny:
                self.assertEqual(result["evaluation"]["decision"]["accessTuple"]["permission"], PROBES[0]["permission"])
                self.assertEqual(result["resource"], "//cloudresourcemanager.googleapis.com/projects/123456789")
                self.assertEqual(result["policy"]["uid"], "example-policy-uid")
                self.assertEqual(result["policy"]["etag"], "example-etag")
                self.assertEqual(len(result["policy"]["rules"]), 2)
                self.assertEqual(result["ruleIndex"], 1)
                self.assertEqual(result["rule"]["conditionExplanation"], {"value": True})
                self.assertEqual(result["rule"]["deny"], "DENY_ACCESS_STATE_DENIED")
            elif batch:
                self.assertEqual([row["decision"]["accessTuple"]["permission"] for row in result],
                                 [probe["permission"] for probe in PROBES])
            else:
                self.assertEqual(result["decision"]["accessTuple"]["permission"], PROBES[0]["permission"])
        else:
            self.assertEqual(stdout.getvalue(), "")
            diagnostic = json.loads(stderr.getvalue().splitlines()[-1])
            self.assertEqual(diagnostic["stage"], "response" if fault else "request")
            self.assertEqual(diagnostic["httpStatus"], None if interrupt or fault or permit_failure else statuses[-1])

    def test_missing_permit_stops_before_any_http_request(self):
        for batch in (False, True, "deny"):
            with self.subTest(batch=batch):
                self.run_case(batch, [], False, [], [], permit_failure=True)

    def test_single_recovers_without_changing_tuple(self):
        self.run_case(False, [429, 429, 200], True, [1, 2], [0, 0, 0])

    def test_deny_recovers_without_changing_tuple_or_policy_projection(self):
        self.run_case("deny", [429, 429, 200], True, [1, 2], [0, 0, 0])

    def test_success_after_quota_still_requires_complete_exact_policy(self):
        for fault in ("missing policy", "ambiguous permission", "missing boundary"):
            with self.subTest(fault=fault):
                self.run_case("deny", [429, 200], False, [1], [0, 0], fault=fault)

    def test_invalid_retry_after_stops(self):
        for batch in (False, True, "deny"):
            for value in ("tomorrow", "-1", "1.5", "", " 7", "７"):
                with self.subTest(batch=batch, value=value):
                    self.run_case(batch, [429], False, [], [0], retry_after=value)

    def test_matrix_recovers_without_duplicate_or_partial_rows(self):
        self.run_case(True, [200, 429, 200, 429, 200], True, [1, 2], [0, 1, 1, 2, 2])

    def test_retry_budget_is_shared_across_matrix(self):
        self.run_case(True, [429, 429, 200, 429, 429, 200, 429, 429], False,
                      [1, 2, 4, 8, 16], [0, 0, 0, 1, 1, 1, 2, 2])

    def test_persistent_quota_rejection_stops(self):
        for batch in (False, True, "deny"):
            with self.subTest(batch=batch):
                self.run_case(batch, [429] * 6, False, [1, 2, 4, 8, 16], [0] * 6)

    def test_other_failure_after_quota_is_not_retried(self):
        for status in (400, 403, 404, 500, 503):
            for batch in (False, True, "deny"):
                with self.subTest(status=status, batch=batch):
                    self.run_case(batch, [429, status], False, [1], [0, 0])

    def test_provider_retry_after_is_honored_within_shared_wait_budget(self):
        for batch in (False, True, "deny"):
            with self.subTest(batch=batch):
                statuses = [429, 200, 200, 200] if batch is True else [429, 200]
                permissions = [0, 0, 1, 2] if batch is True else [0, 0]
                self.run_case(batch, statuses, True, [7], permissions, retry_after="7")
                self.run_case(batch, [429, 429], False, [20], [0, 0], retry_after="20")
                self.run_case(batch, [429], False, [], [0], retry_after="120")

    def test_interrupted_wait_stops_without_another_request(self):
        for batch in (False, True, "deny"):
            with self.subTest(batch=batch):
                self.run_case(batch, [429], False, [1], [0], interrupt=True)


if __name__ == "__main__":
    unittest.main()
