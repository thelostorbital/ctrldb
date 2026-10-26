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
    from apitools.base.py import encoding
    project = "projects/" + target["project"]
    parent = project + "/regions/" + target["region"] + "/subnetworks/" + target["subnetId"]
    address = project + "/regions/" + target["region"] + "/addresses/" + target["name"]
    def decision(client, full, permission, name, resource_type):
        _ctrldb_quota(target["project"])
        response = client.iam.Troubleshoot(
            m.GoogleCloudPolicytroubleshooterIamV3betaTroubleshootIamPolicyRequest(
                accessTuple=m.GoogleCloudPolicytroubleshooterIamV3betaAccessTuple(
                    principal=target["account"], fullResourceName=full,
                    permission=permission,
                    conditionContext=m.GoogleCloudPolicytroubleshooterIamV3betaConditionContext(
                        resource=m.GoogleCloudPolicytroubleshooterIamV3betaConditionContextResource(
                            name=name, service="compute", type=resource_type)))))
        raw = json.loads(encoding.MessageToJson(response))
        return {
            "conditionContext": {"resource": raw["accessTuple"]["conditionContext"]["resource"]},
            "decision": {
                "accessTuple": {key: raw["accessTuple"][key] for key in
                                ("principal", "fullResourceName", "permission")},
                "overall": raw["overallAccessState"],
                "allow": raw["allowPolicyExplanation"]["allowAccessState"],
                "deny": raw["denyPolicyExplanation"]["denyAccessState"],
                "boundary": raw["pabPolicyExplanation"]["principalAccessBoundaryAccessState"],
            },
        }
    # Standalone internal reservation and original subnet use are separate checks.
    # Live insertion/audit acceptance remains a separate release check.
    # The existing parent is always selected by its original numeric ID.
    with CredentialProvidersManager():
        client = apis.GetClientInstance("policytroubleshooter", "v3beta", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        create = decision(client, "//cloudresourcemanager.googleapis.com/" + project,
                          "compute.addresses.createInternal", address, "compute.addresses")
        parent_decision = decision(client, "//compute.googleapis.com/" + parent,
                                  "compute.subnetworks.use", parent, "compute.subnetworks")
        print(json.dumps({"create": create, "parent": parent_decision}))
except Exception:
    sys.stderr.write("SDK address permission read failed; no complete evidence available\n")
    sys.exit(1)
