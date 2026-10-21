# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

import json, sys
try:
    root, text = sys.argv[1:]
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.policytroubleshooter.v3beta import policytroubleshooter_v3beta_messages as m
    target = json.loads(text)
    properties.VALUES.core.account.Set(target["account"])
    properties.VALUES.core.project.Set(target["project"])
    properties.VALUES.core.disable_prompts.Set(True)
    properties.VALUES.core.disable_usage_reporting.Set(True)
    properties.VALUES.core.log_http.Set(False)
    properties.VALUES.core.log_http_redact_token.Set(True)
    properties.VALUES.core.verbosity.Set("error")
    properties.VALUES.core.trace_token.Set("")
    properties.VALUES.auth.impersonate_service_account.Set("")
    properties.VALUES.auth.credential_file_override.Set("")
    properties.VALUES.auth.access_token_file.Set("")
    properties.VALUES.auth.disable_credentials.Set(False)
    properties.VALUES.auth.disable_ssl_validation.Set(False)
    properties.VALUES.auth.authorization_token_file.Set("")
    properties.VALUES.billing.quota_project.Set(target["project"])
    properties.VALUES.api_endpoint_overrides.policytroubleshooter.Set("https://policytroubleshooter.googleapis.com/")
    with CredentialProvidersManager():
        client = apis.GetClientInstance("policytroubleshooter", "v3beta", http_timeout_sec=30, skip_activation_prompt=True)
        client.num_retries = 0
        # The caller derives and validates the exact policy and condition tuple.
        # Never substitute a parent, retry a failed lookup, or enable an API.
        probe = target["probe"]
        response = client.iam.Troubleshoot(
            m.GoogleCloudPolicytroubleshooterIamV3betaTroubleshootIamPolicyRequest(
                accessTuple=m.GoogleCloudPolicytroubleshooterIamV3betaAccessTuple(
                    principal=probe["principal"],
                    fullResourceName=probe["fullResourceName"],
                    permission=probe["permission"],
                    conditionContext=m.GoogleCloudPolicytroubleshooterIamV3betaConditionContext(
                        resource=m.GoogleCloudPolicytroubleshooterIamV3betaConditionContextResource(
                            name=probe["resourceName"],
                            service=probe["resourceService"], type=probe["resourceType"])))))
        from apitools.base.py import encoding
        raw = json.loads(encoding.MessageToJson(response))
        # Retain the authoritative tuple and all four decisions. Do not emit
        # unrelated policy members or omit PAB when it is unknown/unavailable.
        evaluation = {
            "conditionContext": {"resource": raw["accessTuple"]["conditionContext"]["resource"]},
            "decision": {
            "accessTuple": {key: raw["accessTuple"][key] for key in
                            ("principal", "fullResourceName", "permission")},
            "overall": raw["overallAccessState"],
            "allow": raw["allowPolicyExplanation"]["allowAccessState"],
            "deny": raw["denyPolicyExplanation"]["denyAccessState"],
            "boundary": raw["pabPolicyExplanation"]["principalAccessBoundaryAccessState"],
        }}

        # Retain only the exact project policy selected by the Go caller. Rule
        # explanations are ordered like policy.rules in the provider contract.
        parent = "//cloudresourcemanager.googleapis.com/projects/" + target["projectNumber"]
        matches = []
        for resource in raw["denyPolicyExplanation"]["explainedResources"]:
            if resource.get("fullResourceName") == parent:
                for policy in resource.get("explainedPolicies", []):
                    if policy.get("policy", {}).get("name") == target["policyName"]:
                        matches.append(policy)
        if len(matches) != 1 or raw["denyPolicyExplanation"]["permissionDeniable"] is not True:
            raise ValueError("missing exact policy")
        explained = matches[0]
        policy = explained["policy"]
        rules, explanations = policy["rules"], explained["ruleExplanations"]
        permission = "storage.googleapis.com/" + probe["permission"].removeprefix("storage.")
        indices = [i for i, rule in enumerate(rules) if permission in rule["denyRule"]["deniedPermissions"]]
        if len(indices) != 1 or len(explanations) != len(rules):
            raise ValueError("ambiguous rule")
        index = indices[0]
        rule = explanations[index]
        print(json.dumps({"evaluation": evaluation, "resource": parent, "policy": policy,
            "policyDeny": explained["denyAccessState"], "ruleIndex": index,
            "rule": {
                "deny": rule["denyAccessState"],
                "permission": rule["combinedDeniedPermission"]["permissionMatchingState"],
                "principal": rule["combinedDeniedPrincipal"]["membership"],
                "exceptionPermission": rule["combinedExceptionPermission"]["permissionMatchingState"],
                "exceptionPrincipal": rule["combinedExceptionPrincipal"]["membership"],
                "condition": rule["condition"]["expression"],
                "conditionExplanation": rule["conditionExplanation"]}}))

except Exception:
    sys.stderr.write("SDK backup deny explanation read failed; no complete evidence available\n")
    sys.exit(1)
