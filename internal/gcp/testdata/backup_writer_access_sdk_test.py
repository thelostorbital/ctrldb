# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Execute the real fixed SDK projection against synthetic API responses."""
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

SOURCE = (Path(__file__).resolve().parents[1] / "backup_deny_access.py").read_text()
PROJECT = "//cloudresourcemanager.googleapis.com/projects/123456789"
PREFIX = "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/"
OWN, OTHER = PREFIX + "home", PREFIX + "dr"

def fixture():
    probe = {"principal": "writer@example-project.iam.gserviceaccount.com",
             "permission": "storage.objects.delete",
             "fullResourceName": "//storage.googleapis.com/projects/_/buckets/example-home",
             "resourceName": "projects/_/buckets/example-home/objects/staging/probe",
             "resourceService": "storage.googleapis.com", "resourceType": "storage.googleapis.com/Object"}
    target = {"account": "operator@example.invalid", "project": "example-project",
              "projectNumber": "123456789", "probe": probe, "policyName": OWN, "otherPolicyName": OTHER}
    expression = "resource.matchTagId('tagKeys/123', 'tagValues/456')"
    rule = {"denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO",
            "combinedDeniedPermission": {"permissionMatchingState": "PERMISSION_PATTERN_MATCHED"},
            "combinedDeniedPrincipal": {"membership": "MEMBERSHIP_MATCHED"},
            "combinedExceptionPermission": {"permissionMatchingState": "PERMISSION_PATTERN_NOT_MATCHED"},
            "combinedExceptionPrincipal": {"membership": "MEMBERSHIP_NOT_MATCHED"},
            "condition": {"expression": expression},
            "conditionExplanation": {"evaluationStates": [{"end": len(expression)}]}}
    policies = []
    for name in (OWN, OTHER):
        policies.append({"denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO",
                         "policy": {"name": name, "rules": [{"denyRule": {"deniedPermissions": ["storage.googleapis.com/objects.delete"]}}]},
                         "ruleExplanations": [copy.deepcopy(rule)]})
    raw = {"accessTuple": {"principal": probe["principal"], "permission": probe["permission"],
                          "fullResourceName": probe["fullResourceName"],
                          "conditionContext": {"resource": {"name": probe["resourceName"], "service": probe["resourceService"], "type": probe["resourceType"]}}},
           "overallAccessState": "UNKNOWN_INFO", "allowPolicyExplanation": {"allowAccessState": "ALLOW_ACCESS_STATE_GRANTED"},
           "pabPolicyExplanation": {"principalAccessBoundaryAccessState": "PAB_ACCESS_STATE_NOT_ENFORCED"},
           "denyPolicyExplanation": {"denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO", "permissionDeniable": True,
                                     "explainedResources": [{"fullResourceName": PROJECT, "denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO", "explainedPolicies": policies}]}}
    return target, raw

def execute(target, response):
    modules = {}
    def module(name):
        if name not in modules:
            value = types.ModuleType(name); value.__path__ = []
            modules[name] = value
            if "." in name:
                parent, child = name.rsplit(".", 1); setattr(module(parent), child, value)
        return modules[name]
    settings = []
    class Setting:
        def __init__(self, name=""): self.name = name
        def __getattr__(self, key): return Setting(self.name + "." + key)
        def Set(self, value): settings.append((self.name, value))
    module("googlecloudsdk.core.properties").VALUES = Setting()
    module("googlecloudsdk.core.credentials.creds_context_managers").CredentialProvidersManager = contextlib.nullcontext
    calls = []
    def troubleshoot(request):
        calls.append(request)
        assert request.accessTuple.principal == target["probe"]["principal"]
        assert request.accessTuple.conditionContext.resource.name == target["probe"]["resourceName"]
        return response
    client = types.SimpleNamespace(iam=types.SimpleNamespace(Troubleshoot=troubleshoot))
    module("googlecloudsdk.api_lib.util.apis").GetClientInstance = lambda *a, **k: client
    messages = module("googlecloudsdk.generated_clients.apis.policytroubleshooter.v3beta.policytroubleshooter_v3beta_messages")
    messages.__getattr__ = lambda name: lambda **kwargs: types.SimpleNamespace(**kwargs)
    module("apitools.base.py.encoding").MessageToJson = json.dumps
    stdout, stderr = io.StringIO(), io.StringIO()
    status = 0
    with patch.dict(sys.modules, modules), patch.object(sys, "argv", ["sdk", "/synthetic-sdk", json.dumps(target)]), patch.object(sys, "path", list(sys.path)), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try: exec(compile(SOURCE, "backup_deny_access.py", "exec"), {"_ctrldb_quota": lambda project: None})
        except SystemExit as error: status = error.code
    return status, stdout.getvalue(), stderr.getvalue(), calls, settings

class ProjectionTests(unittest.TestCase):
    def test_complete_pair_and_original_decision(self):
        target, raw = fixture()
        status, out, err, calls, settings = execute(target, raw)
        self.assertEqual((status, err, len(calls)), (0, "", 1))
        value = json.loads(out)
        self.assertEqual(value["evaluation"]["decision"]["deny"], "DENY_ACCESS_STATE_UNKNOWN_INFO")
        self.assertEqual([p["name"] for p in value["resources"][0]["policies"]], [OWN, OTHER])
        self.assertEqual(value["resources"][0]["policies"][1]["rules"][0]["conditionExplanation"], raw["denyPolicyExplanation"]["explainedResources"][0]["explainedPolicies"][1]["ruleExplanations"][0]["conditionExplanation"])
        self.assertIn((".api_endpoint_overrides.policytroubleshooter", "https://policytroubleshooter.googleapis.com/"), settings)
        self.assertIn((".auth.impersonate_service_account", ""), settings)

    def test_unknown_ancestor_is_retained_without_unrelated_members(self):
        target, raw = fixture()
        raw["denyPolicyExplanation"]["explainedResources"].append({
            "fullResourceName": "//cloudresourcemanager.googleapis.com/organizations/987654321",
            "denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO",
            "explainedPolicies": [{"denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO",
                                   "policy": {"name": "policies/cloudresourcemanager.googleapis.com%2Forganizations%2F987654321/denypolicies/foreign",
                                              "rules": [{"denyRule": {"deniedPrincipals": ["SYNTHETIC_UNRELATED_MEMBER"]}}]}}]})
        status, out, err, _, _ = execute(target, raw)
        self.assertEqual((status, err), (0, ""))
        ancestor = json.loads(out)["resources"][1]
        self.assertEqual(ancestor["deny"], "DENY_ACCESS_STATE_UNKNOWN_INFO")
        self.assertEqual(ancestor["policies"][0]["deny"], "DENY_ACCESS_STATE_UNKNOWN_INFO")
        self.assertIsNone(ancestor["policies"][0]["policy"])
        self.assertNotIn("SYNTHETIC_UNRELATED_MEMBER", out)

    def test_redacted_entries_are_not_dropped(self):
        target, raw = fixture()
        raw["denyPolicyExplanation"]["explainedResources"].append({
            "denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO",
            "explainedPolicies": [{"denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO"}]})
        status, out, err, _, _ = execute(target, raw)
        self.assertEqual((status, err), (0, ""))
        entry = json.loads(out)["resources"][1]
        self.assertEqual(entry["resource"], "")
        self.assertEqual(entry["policies"][0]["name"], "")

    def test_incomplete_decisions_and_excessive_lists_fail(self):
        for fault in ("missing state", "missing resources", "too many resources", "too many policies"):
            with self.subTest(fault=fault):
                target, raw = fixture(); deny = raw["denyPolicyExplanation"]
                if fault == "missing state": del deny["explainedResources"][0]["denyAccessState"]
                elif fault == "missing resources": del deny["explainedResources"]
                elif fault == "too many resources": deny["explainedResources"] *= 33
                else: deny["explainedResources"][0]["explainedPolicies"] *= 251
                status, out, err, _, _ = execute(target, raw)
                self.assertEqual((status, out), (1, ""))
                self.assertIn("no complete evidence", err)
                self.assertNotIn("example-project", err)

    def test_original_single_policy_projection_remains_available(self):
        target, raw = fixture(); del target["otherPolicyName"]
        status, out, err, _, _ = execute(target, raw)
        self.assertEqual((status, err), (0, ""))
        value = json.loads(out)
        self.assertEqual(value["policy"]["name"], OWN)
        self.assertEqual(value["ruleIndex"], 0)
        self.assertNotIn("resources", value)

if __name__ == "__main__":
    unittest.main()
