# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

import json, sys, time
stage = "setup"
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
        # Only a definite quota rejection of this read may be retried. The
        # budget bounds waits for this exact policy read; parent process
        # cancellation and the original evidence deadline remain authoritative.
        retry_delays = iter((1, 2, 4, 8, 16))
        retry_wait_remaining = [31]
        def troubleshoot(request):
            while True:
                try:
                    _ctrldb_quota(target["project"])
                    return client.iam.Troubleshoot(request)
                except Exception as error:
                    status = getattr(error, "status_code", None)
                    if type(status) is not int or status != 429:
                        raise
                    delay = next(retry_delays, None)
                    if delay is None:
                        raise
                    # Never retry earlier than a provider Retry-After. Unknown
                    # forms or a wait beyond our budget fail closed.
                    retry_after = getattr(error, "response", {}).get("retry-after")
                    if retry_after is not None:
                        if not isinstance(retry_after, str) or not retry_after.isascii() or not retry_after.isdigit() or len(retry_after) > 2:
                            raise
                        delay = max(delay, int(retry_after))
                    if delay > retry_wait_remaining[0]:
                        raise
                    retry_wait_remaining[0] -= delay
                    time.sleep(delay)
        # The caller derives and validates the exact policy and condition tuple.
        # Never substitute a parent or enable an API; only HTTP 429 is retried.
        probe = target["probe"]
        stage = "request"
        response = troubleshoot(
            m.GoogleCloudPolicytroubleshooterIamV3betaTroubleshootIamPolicyRequest(
                accessTuple=m.GoogleCloudPolicytroubleshooterIamV3betaAccessTuple(
                    principal=probe["principal"],
                    fullResourceName=probe["fullResourceName"],
                    permission=probe["permission"],
                    conditionContext=m.GoogleCloudPolicytroubleshooterIamV3betaConditionContext(
                        resource=m.GoogleCloudPolicytroubleshooterIamV3betaConditionContextResource(
                            name=probe["resourceName"],
                            service=probe["resourceService"], type=probe["resourceType"])))))
        stage = "response"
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

        if target.get("otherPolicyName"):
            # Preserve every resource and policy decision. Selecting just the
            # two known policies could hide another applicable deny. Full
            # policy bodies are emitted only for the two original policies;
            # missing names and unknown foreign decisions fail in Go.
            selected = {target["policyName"], target["otherPolicyName"]}
            def project_rule(rule):
                return {
                    "deny": rule["denyAccessState"],
                    "permission": rule.get("combinedDeniedPermission", {}).get("permissionMatchingState", ""),
                    "principal": rule.get("combinedDeniedPrincipal", {}).get("membership", ""),
                    "exceptionPermission": rule.get("combinedExceptionPermission", {}).get("permissionMatchingState", ""),
                    "exceptionPrincipal": rule.get("combinedExceptionPrincipal", {}).get("membership", ""),
                    "condition": rule.get("condition", {}).get("expression", ""),
                    "conditionExplanation": rule.get("conditionExplanation", {})}
            explained_resources = raw["denyPolicyExplanation"]["explainedResources"]
            if not isinstance(explained_resources, list) or not 1 <= len(explained_resources) <= 32:
                raise ValueError("incomplete deny resources")
            resources = []
            for resource in explained_resources:
                explained = resource.get("explainedPolicies", [])
                if not isinstance(explained, list) or len(explained) > 500:
                    raise ValueError("incomplete deny policies")
                policies = []
                for policy in explained:
                    body = policy.get("policy", {})
                    name = body.get("name", "")
                    selected_policy = name in selected
                    policies.append({"name": name, "deny": policy["denyAccessState"],
                                     "policy": body if selected_policy else None,
                                     "rules": [project_rule(rule) for rule in policy.get("ruleExplanations", [])] if selected_policy else []})
                resources.append({"resource": resource.get("fullResourceName", ""),
                                  "deny": resource["denyAccessState"], "policies": policies})
            print(json.dumps({"evaluation": evaluation,
                              "permissionDeniable": raw["denyPolicyExplanation"]["permissionDeniable"],
                              "resources": resources}))
            sys.exit(0)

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

except Exception as error:
    # Never log exception messages, response bodies, tuples or credentials.
    status = getattr(error, "status_code", None)
    if type(status) is not int or not 100 <= status <= 599:
        status = None
    category = "http" if status is not None else (
        "missing-field" if stage == "response" and isinstance(error, KeyError)
        else "invalid-response" if stage == "response" else "unavailable")
    sys.stderr.write("SDK backup deny explanation read failed; no complete evidence available\n")
    sys.stderr.write(json.dumps({"stage": stage, "category": category,
                                 "httpStatus": status}, sort_keys=True) + "\n")
    sys.exit(1)
