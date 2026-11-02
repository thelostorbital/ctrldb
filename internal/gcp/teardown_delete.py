# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Fixed single-dispatch disposable teardown deletion; caller owns evidence, admission and durable intent.

Each deletion addresses exactly one resource by its recorded identity with a
provider precondition (etag, generation or metageneration) where the API offers
one. The explicit instance-protection kind disables protection on the recorded
VM; the caller must verify that change before requesting deletion. Nothing is
listed, selected by name pattern or retried here.
"""
import base64
import json
import sys

COMPUTE = {
    "compute-firewall": ("firewalls", "ComputeFirewallsDeleteRequest", "firewall", None),
    "compute-network": ("networks", "ComputeNetworksDeleteRequest", "network", None),
    "compute-address": ("addresses", "ComputeAddressesDeleteRequest", "address", "region"),
    "compute-router": ("routers", "ComputeRoutersDeleteRequest", "router", "region"),
    "compute-subnetwork": ("subnetworks", "ComputeSubnetworksDeleteRequest", "subnetwork", "region"),
    "compute-instance-protection": ("instances", "ComputeInstancesSetDeletionProtectionRequest", "resource", "zone"),
    "compute-instance": ("instances", "ComputeInstancesDeleteRequest", "instance", "zone"),
    "compute-disk": ("disks", "ComputeDisksDeleteRequest", "disk", "zone"),
}
KINDS = tuple(COMPUTE) + (
    "alert-channel", "alert-policy", "bucket", "deny-policy", "iam-role", "metric-descriptor",
    "object", "project-binding", "secret", "service-account", "tag-binding", "tag-key", "tag-value",
    "transfer-job",
)


def configure(target):
    from googlecloudsdk.core import properties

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
    return properties


def request_for(target, properties):
    """Returns (service, version, method name, request message, messages module)."""
    kind, name = target["kind"], target["name"]
    if kind in ("alert-channel", "alert-policy", "metric-descriptor"):
        from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_messages as m
        properties.VALUES.api_endpoint_overrides.monitoring.Set("https://monitoring.googleapis.com/")
        if kind == "alert-channel":
            # force is omitted (default false): a channel still referenced by a policy is refused.
            return "monitoring", "v3", ("projects_notificationChannels", "Delete"), m.MonitoringProjectsNotificationChannelsDeleteRequest(name=name), m
        if kind == "alert-policy":
            return "monitoring", "v3", ("projects_alertPolicies", "Delete"), m.MonitoringProjectsAlertPoliciesDeleteRequest(name=name), m
        return "monitoring", "v3", ("projects_metricDescriptors", "Delete"), m.MonitoringProjectsMetricDescriptorsDeleteRequest(name=name), m
    if kind in ("bucket", "object"):
        from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
        properties.VALUES.api_endpoint_overrides.storage.Set("https://storage.googleapis.com/storage/v1/")
        if kind == "bucket":
            return "storage", "v1", ("buckets", "Delete"), m.StorageBucketsDeleteRequest(bucket=name, ifMetagenerationMatch=int(target["metageneration"])), m
        generation = int(target["generation"])
        return "storage", "v1", ("objects", "Delete"), m.StorageObjectsDeleteRequest(bucket=target["bucket"], object=name, generation=generation, ifGenerationMatch=generation), m
    if kind == "secret":
        from googlecloudsdk.generated_clients.apis.secretmanager.v1 import secretmanager_v1_messages as m
        properties.VALUES.api_endpoint_overrides.secrets.Set("https://secretmanager.googleapis.com/")
        return "secretmanager", "v1", ("projects_secrets", "Delete"), m.SecretmanagerProjectsSecretsDeleteRequest(name=name, etag=target["etag"]), m
    if kind == "deny-policy":
        from googlecloudsdk.generated_clients.apis.iam.v2 import iam_v2_messages as m
        properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
        return "iam", "v2", ("policies", "Delete"), m.IamPoliciesDeleteRequest(name=name, etag=target["etag"]), m
    if kind in ("tag-binding", "tag-key", "tag-value"):
        from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v3 import cloudresourcemanager_v3_messages as m
        endpoint = "https://cloudresourcemanager.googleapis.com/"
        if kind == "tag-binding":
            # Regional bucket bindings live behind the location-specific Tags endpoint.
            endpoint = "https://" + target["location"] + "-cloudresourcemanager.googleapis.com/"
        properties.VALUES.api_endpoint_overrides.cloudresourcemanager.Set(endpoint)
        if kind == "tag-binding":
            return "cloudresourcemanager", "v3", ("tagBindings", "Delete"), m.CloudresourcemanagerTagBindingsDeleteRequest(name=name), m
        if kind == "tag-key":
            return "cloudresourcemanager", "v3", ("tagKeys", "Delete"), m.CloudresourcemanagerTagKeysDeleteRequest(name=name, etag=target["etag"]), m
        return "cloudresourcemanager", "v3", ("tagValues", "Delete"), m.CloudresourcemanagerTagValuesDeleteRequest(name=name, etag=target["etag"]), m
    if kind in COMPUTE:
        from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_messages as m
        properties.VALUES.api_endpoint_overrides.compute.Set("https://compute.googleapis.com/compute/v1/")
        collection, request, field, scope = COMPUTE[kind]
        # Compute addresses the original incarnation by its numeric ID; the
        # request ID makes the single dispatch idempotent on the provider.
        fields = {"project": target["project"], field: name, "requestId": target["requestId"]}
        if scope:
            fields[scope] = target["scope"]
        method = "Delete"
        if kind == "compute-instance-protection":
            fields["deletionProtection"] = False
            method = "SetDeletionProtection"
        return "compute", "v1", (collection, method), getattr(m, request)(**fields), m
    if kind in ("service-account", "iam-role"):
        from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_messages as m
        properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
        if kind == "service-account":
            return "iam", "v1", ("projects_serviceAccounts", "Delete"), m.IamProjectsServiceAccountsDeleteRequest(name="projects/-/serviceAccounts/" + name), m
        # SDK observations encode bytes with the URL-safe alphabet. Preserve
        # those exact bytes while retaining strict malformed-input rejection.
        etag = base64.b64decode(target["etag"], altchars=b"-_", validate=True)
        return "iam", "v1", ("projects_roles", "Delete"), m.IamProjectsRolesDeleteRequest(name=name, etag=etag), m
    if kind == "project-binding":
        from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v1 import cloudresourcemanager_v1_messages as m
        from apitools.base.py import encoding
        properties.VALUES.api_endpoint_overrides.cloudresourcemanager.Set("https://cloudresourcemanager.googleapis.com/")
        # The complete reviewed policy carries the observed etag, so a concurrent
        # change fails instead of being overwritten.
        policy = encoding.JsonToMessage(m.Policy, json.dumps(target["body"]))
        body = m.SetIamPolicyRequest(policy=policy, updateMask="bindings,etag")
        return "cloudresourcemanager", "v1", ("projects", "SetIamPolicy"), m.CloudresourcemanagerProjectsSetIamPolicyRequest(resource=name, setIamPolicyRequest=body), m
    if kind == "transfer-job":
        from googlecloudsdk.generated_clients.apis.storagetransfer.v1 import storagetransfer_v1_messages as m
        properties.VALUES.api_endpoint_overrides.transfer.Set("https://storagetransfer.googleapis.com/")
        # Transfer jobs are never hard-deleted; DELETED is terminal and stops schedules.
        body = m.UpdateTransferJobRequest(projectId=target["project"], transferJob=m.TransferJob(status=m.TransferJob.StatusValueValuesEnum.DELETED), updateTransferJobFieldMask="status")
        return "storagetransfer", "v1", ("transferJobs", "Patch"), m.StoragetransferTransferJobsPatchRequest(jobName=name, updateTransferJobRequest=body), m
    raise ValueError("unsupported kind")


def validate(target):
    if not isinstance(target, dict) or target.get("kind") not in KINDS or not target.get("name") or not target.get("project") or not target.get("account"):
        raise ValueError("invalid target")
    if target["kind"] in ("secret", "deny-policy", "iam-role", "tag-key", "tag-value") and not target.get("etag"):
        raise ValueError("missing etag")
    if target["kind"] in COMPUTE:
        if not str(target["name"]).isdigit() or len(str(target.get("requestId", ""))) != 36:
            raise ValueError("compute deletion requires numeric identity and request id")
        if COMPUTE[target["kind"]][3] and not target.get("scope"):
            raise ValueError("missing location")
    if target["kind"] == "service-account" and not str(target["name"]).isdigit():
        raise ValueError("service accounts are deleted by unique id")
    if target["kind"] == "project-binding":
        body = target.get("body")
        if not isinstance(body, dict) or not body.get("etag") or body.get("version") != 3 or not isinstance(body.get("bindings"), list):
            raise ValueError("project policy must be complete and etag-bound")
    if target["kind"] == "bucket" and not str(target.get("metageneration", "")).isdigit():
        raise ValueError("missing metageneration")
    if target["kind"] == "object" and (not str(target.get("generation", "")).isdigit() or not target.get("bucket")):
        raise ValueError("missing generation")
    if target["kind"] == "tag-binding" and not target.get("location"):
        raise ValueError("missing location")


def delete(root, target):
    validate(target)
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding

    properties = configure(target)
    service, version, (collection, method), request, _ = request_for(target, properties)
    with CredentialProvidersManager():
        client = apis.GetClientInstance(service, version, http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        result = getattr(getattr(client, collection), method)(request)
    if result is None:
        return "{}"
    text = encoding.MessageToJson(result)
    return text if text else "{}"


def main():
    try:
        root, text = sys.argv[1:]
        print(delete(root, json.loads(text)))
    except Exception:
        sys.stderr.write("teardown deletion outcome unknown; preserve records and investigate\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
