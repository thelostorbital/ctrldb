# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Installed Cloud SDK IAM request contracts; fake HTTP, no credentials or network."""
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
TARGET = dict(account="operator@example.invalid", project="example-project",
              zone="us-central1-a", name="ctrldb-example-network",
              permission="compute.networks.create")


class HTTP:
    def __init__(self, status=200, omit_pab=False):
        self.calls = []
        self.status = status
        self.omit_pab = omit_pab

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        request = json.loads(body)
        self.calls.append((uri, method, request))
        if self.status != 200:
            response = {"error": {"code": self.status, "message": "SYNTHETIC_SECRET"}}
        else:
            response = {
                "accessTuple": request["accessTuple"], "overallAccessState": "CAN_ACCESS",
                "allowPolicyExplanation": {"allowAccessState": "ALLOW_ACCESS_STATE_GRANTED"},
                "denyPolicyExplanation": {"denyAccessState": "DENY_ACCESS_STATE_NOT_DENIED"},
                "pabPolicyExplanation": {"principalAccessBoundaryAccessState": "PAB_ACCESS_STATE_NOT_ENFORCED"},
            }
            if self.omit_pab:
                del response["pabPolicyExplanation"]
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(response).encode()


class PlannedIAMSDKTest(unittest.TestCase):
    def run_bridge(self, name, target, status=200, omit_pab=False):
        http = HTTP(status, omit_pab)
        client = policytroubleshooter_v3beta_client.PolicytroubleshooterV3beta(
            get_credentials=False, http=http)
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ), mock.patch.object(sys, "argv", [str(PROGRAMS / name), ROOT, json.dumps(target)]), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), mock.patch("time.sleep") as sleep:
            if status != 200 or omit_pab:
                with self.assertRaises(SystemExit) as outcome:
                    runpy.run_path(str(PROGRAMS / name), run_name="__main__", init_globals={"_ctrldb_quota": lambda project: None})
                self.assertEqual(outcome.exception.code, 1)
            else:
                runpy.run_path(str(PROGRAMS / name), run_name="__main__", init_globals={"_ctrldb_quota": lambda project: None})
            get.assert_called_once_with("policytroubleshooter", "v3beta", http_timeout_sec=30,
                                        skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        retries = name == "iam_context.py" and status == 429
        self.assertEqual(len(http.calls), 6 if retries else 1)
        self.assertEqual(sleep.call_args_list, [mock.call(n) for n in (1, 2, 4, 8, 16)] if retries else [])
        self.assertNotIn("SYNTHETIC_SECRET", stdout.getvalue() + stderr.getvalue())
        if status != 200 or omit_pab:
            if name == "iam_context.py":
                diagnostic = json.loads(stderr.getvalue().splitlines()[-1])
                self.assertEqual(diagnostic, {
                    "stage": "response" if omit_pab else "request",
                    "category": "missing-field" if omit_pab else "http",
                    "httpStatus": None if omit_pab else status,
                })
            self.assertEqual(stdout.getvalue(), "")
            return http.calls[0], None
        self.assertEqual(stderr.getvalue(), "")
        return http.calls[0], json.loads(stdout.getvalue())

    def test_project_and_future_child_requests(self):
        cases = [
            ("project_iam.py", TARGET, "compute.networks.create", None),
            ("network_create_iam.py", TARGET, "compute.networks.create",
             dict(name="projects/example-project/global/networks/ctrldb-example-network",
                  service="compute", type="compute.networks")),
            ("disk_label_iam.py", dict(TARGET, name="ctrldb-example-disk"),
             "compute.disks.setLabels",
             dict(name="projects/example-project/zones/us-central1-a/disks/ctrldb-example-disk",
                  service="compute.googleapis.com", type="compute.googleapis.com/Disk")),
        ]
        for name, target, permission, resource in cases:
            with self.subTest(name=name):
                (uri, method, request), output = self.run_bridge(name, target)
                self.assertEqual(uri.split("?")[0], "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot")
                self.assertEqual(method, "POST")
                access = dict(principal=TARGET["account"],
                              fullResourceName="//cloudresourcemanager.googleapis.com/projects/example-project",
                              permission=permission)
                if resource is not None:
                    access["conditionContext"] = dict(resource=resource)
                self.assertEqual(request, {"accessTuple": access})
                if resource is None:
                    self.assertEqual(output["accessTuple"], {key: access[key] for key in
                                                              ("principal", "fullResourceName", "permission")})
                    self.assertEqual(output["boundary"], "PAB_ACCESS_STATE_NOT_ENFORCED")
                else:
                    self.assertEqual(output["conditionContext"], dict(resource=resource))
                    self.assertEqual(output["decision"]["boundary"], "PAB_ACCESS_STATE_NOT_ENFORCED")

    def test_replication_and_contextual_requests(self):
        principal = "serviceAccount:copy@example-project.iam.gserviceaccount.com"
        resource = "//storage.googleapis.com/projects/_/buckets/example-backup"
        replication = dict(TARGET, principal=principal, resource=resource,
                           permission="storage.objects.get")
        context_resource = dict(name="projects/example-project/global/networks/ctrldb-example-network",
                                service="compute", type="compute.networks")
        contextual = dict(TARGET, probe=dict(principal=TARGET["account"],
                                             fullResourceName="//cloudresourcemanager.googleapis.com/projects/example-project",
                                             permission="compute.networks.create",
                                             resourceName=context_resource["name"],
                                             resourceService=context_resource["service"],
                                             resourceType=context_resource["type"]))
        for name, target, access, is_contextual in (
            ("replication_iam.py", replication,
             dict(principal=principal, fullResourceName=resource, permission="storage.objects.get"), False),
            ("iam_context.py", contextual,
             dict(principal=TARGET["account"],
                  fullResourceName="//cloudresourcemanager.googleapis.com/projects/example-project",
                  permission="compute.networks.create",
                  conditionContext=dict(resource=context_resource)), True),
        ):
            with self.subTest(name=name):
                (uri, method, request), output = self.run_bridge(name, target)
                self.assertEqual(uri.split("?")[0], "https://policytroubleshooter.googleapis.com/v3beta/iam:troubleshoot")
                self.assertEqual(method, "POST")
                self.assertEqual(request, {"accessTuple": access})
                if is_contextual:
                    self.assertEqual(output["conditionContext"], dict(resource=context_resource))
                    self.assertEqual(output["decision"]["boundary"], "PAB_ACCESS_STATE_NOT_ENFORCED")
                else:
                    self.assertEqual(output["accessTuple"], access)
                    self.assertEqual(output["boundary"], "PAB_ACCESS_STATE_NOT_ENFORCED")

    def test_denied_and_transient_responses_never_emit_success(self):
        for name in ("project_iam.py", "network_create_iam.py", "disk_label_iam.py",
                     "replication_iam.py", "iam_context.py"):
            for status in (403, 429, 500, 503):
                with self.subTest(name=name, status=status):
                    target = self.target_for(name)
                    self.run_bridge(name, target, status)

    def test_missing_access_boundary_decision_never_emits_partial_success(self):
        for name in ("project_iam.py", "network_create_iam.py", "disk_label_iam.py",
                     "replication_iam.py", "iam_context.py"):
            with self.subTest(name=name):
                self.run_bridge(name, self.target_for(name), omit_pab=True)

    @staticmethod
    def target_for(name):
        if name == "replication_iam.py":
            return dict(TARGET, principal="serviceAccount:copy@example-project.iam.gserviceaccount.com",
                        resource="//storage.googleapis.com/projects/_/buckets/example-backup")
        if name == "iam_context.py":
            return dict(TARGET, probe=dict(principal=TARGET["account"],
                                           fullResourceName="//cloudresourcemanager.googleapis.com/projects/example-project",
                                           permission="compute.networks.create",
                                           resourceName="projects/example-project/global/networks/ctrldb-example-network",
                                           resourceService="compute", resourceType="compute.networks"))
        return TARGET


if __name__ == "__main__":
    unittest.main()
