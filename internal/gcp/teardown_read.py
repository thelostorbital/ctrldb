# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Fixed read-only observation of one recorded teardown resource.

Each kind reads exactly one resource by its recorded identity. Only an HTTP 404
becomes {"exists": false}; every other failure exits non-zero so the caller
stops. Nothing is listed by name pattern or label, and nothing is mutated.
"""
import json
import sys

COMPUTE = {
    "compute-firewall": ("firewalls", "ComputeFirewallsGetRequest", "firewall", None),
    "compute-network": ("networks", "ComputeNetworksGetRequest", "network", None),
    "compute-address": ("addresses", "ComputeAddressesGetRequest", "address", "region"),
    "compute-router": ("routers", "ComputeRoutersGetRequest", "router", "region"),
    "compute-subnetwork": ("subnetworks", "ComputeSubnetworksGetRequest", "subnetwork", "region"),
    "compute-instance": ("instances", "ComputeInstancesGetRequest", "instance", "zone"),
    "compute-disk": ("disks", "ComputeDisksGetRequest", "disk", "zone"),
}
OPERATIONS = {
    None: ("globalOperations", "ComputeGlobalOperationsGetRequest"),
    "region": ("regionOperations", "ComputeRegionOperationsGetRequest"),
    "zone": ("zoneOperations", "ComputeZoneOperationsGetRequest"),
}
KINDS = tuple(COMPUTE) + (
    "compute-operation", "service-account", "iam-role", "project-policy", "secret", "deny-policy",
    "tag-binding", "tag-key", "tag-value", "bucket", "objects", "alert-policy", "alert-channel",
    "metric-descriptor", "transfer-job",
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


def validate(target):
    if not isinstance(target, dict) or target.get("kind") not in KINDS or not target.get("account") or not target.get("project") or not target.get("name"):
        raise ValueError("invalid target")
    kind = target["kind"]
    scope = COMPUTE.get(kind, (None, None, None, None))[3]
    if kind == "compute-operation":
        scope = target.get("scopeKind")
        if scope not in (None, "region", "zone"):
            raise ValueError("invalid operation scope")
    if scope and not target.get("scope"):
        raise ValueError("missing location")
    if kind == "tag-binding" and (not target.get("location") or not str(target.get("parent", "")).startswith("//storage.googleapis.com/projects/_/buckets/")):
        raise ValueError("missing location or parent")


def observe(root, target):
    validate(target)
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding
    from apitools.base.py import exceptions

    properties = configure(target)
    kind, name, project = target["kind"], target["name"], target["project"]

    def client(api, version):
        made = apis.GetClientInstance(api, version, http_timeout_sec=20, skip_activation_prompt=True)
        made.num_retries = 0
        return made

    def found(message):
        return {"exists": True, "resource": json.loads(encoding.MessageToJson(message))}

    with CredentialProvidersManager():
        try:
            if kind in COMPUTE or kind == "compute-operation":
                from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_messages as m
                properties.VALUES.api_endpoint_overrides.compute.Set("https://compute.googleapis.com/compute/v1/")
                c = client("compute", "v1")
                if kind == "compute-operation":
                    collection, request = OPERATIONS[target.get("scopeKind")]
                    fields = {"project": project, "operation": name}
                    if target.get("scopeKind"):
                        fields[target["scopeKind"]] = target["scope"]
                    return found(getattr(c, collection).Get(getattr(m, request)(**fields)))
                collection, request, field, scope = COMPUTE[kind]
                fields = {"project": project, field: name}
                if scope:
                    fields[scope] = target["scope"]
                return found(getattr(c, collection).Get(getattr(m, request)(**fields)))
            if kind in ("service-account", "iam-role"):
                from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_messages as m
                properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
                c = client("iam", "v1")
                if kind == "service-account":
                    return found(c.projects_serviceAccounts.Get(m.IamProjectsServiceAccountsGetRequest(name="projects/-/serviceAccounts/" + name)))
                return found(c.projects_roles.Get(m.IamProjectsRolesGetRequest(name=name)))
            if kind == "project-policy":
                from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v1 import cloudresourcemanager_v1_messages as m
                properties.VALUES.api_endpoint_overrides.cloudresourcemanager.Set("https://cloudresourcemanager.googleapis.com/")
                c = client("cloudresourcemanager", "v1")
                body = m.GetIamPolicyRequest(options=m.GetPolicyOptions(requestedPolicyVersion=3))
                return found(c.projects.GetIamPolicy(m.CloudresourcemanagerProjectsGetIamPolicyRequest(resource=name, getIamPolicyRequest=body)))
            if kind == "secret":
                from googlecloudsdk.generated_clients.apis.secretmanager.v1 import secretmanager_v1_messages as m
                properties.VALUES.api_endpoint_overrides.secrets.Set("https://secretmanager.googleapis.com/")
                return found(client("secretmanager", "v1").projects_secrets.Get(m.SecretmanagerProjectsSecretsGetRequest(name=name)))
            if kind == "deny-policy":
                from googlecloudsdk.generated_clients.apis.iam.v2 import iam_v2_messages as m
                properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
                return found(client("iam", "v2").policies.Get(m.IamPoliciesGetRequest(name=name)))
            if kind in ("tag-binding", "tag-key", "tag-value"):
                from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v3 import cloudresourcemanager_v3_messages as m
                endpoint = "https://cloudresourcemanager.googleapis.com/"
                if kind == "tag-binding":
                    endpoint = "https://" + target["location"] + "-cloudresourcemanager.googleapis.com/"
                properties.VALUES.api_endpoint_overrides.cloudresourcemanager.Set(endpoint)
                c = client("cloudresourcemanager", "v3")
                if kind == "tag-key":
                    return found(c.tagKeys.Get(m.CloudresourcemanagerTagKeysGetRequest(name=name)))
                if kind == "tag-value":
                    return found(c.tagValues.Get(m.CloudresourcemanagerTagValuesGetRequest(name=name)))
                # Bindings have no get; list the bindings of the one recorded parent.
                rows, token = [], None
                for _ in range(20):
                    page = c.tagBindings.List(m.CloudresourcemanagerTagBindingsListRequest(parent=target["parent"], pageSize=300, pageToken=token))
                    rows.extend(json.loads(encoding.MessageToJson(b)) for b in page.tagBindings)
                    token = page.nextPageToken
                    if not token:
                        break
                else:
                    raise ValueError("unbounded tag bindings")
                matches = [row for row in rows if row.get("name") == name]
                return {"exists": bool(matches), "resource": matches[0] if matches else None}
            if kind in ("bucket", "objects"):
                from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
                properties.VALUES.api_endpoint_overrides.storage.Set("https://storage.googleapis.com/storage/v1/")
                c = client("storage", "v1")
                if kind == "bucket":
                    params = m.StandardQueryParameters(fields="id,name,projectNumber,generation,metageneration,timeCreated,location,softDeletePolicy,versioning")
                    return found(c.buckets.Get(m.StorageBucketsGetRequest(bucket=name), global_params=params))
                rows, token = [], None
                params = m.StandardQueryParameters(fields="items(name,generation,size),nextPageToken")
                for _ in range(200):
                    page = c.objects.List(m.StorageObjectsListRequest(bucket=name, versions=True, pageToken=token, maxResults=1000), global_params=params)
                    rows.extend(json.loads(encoding.MessageToJson(o)) for o in page.items)
                    token = page.nextPageToken
                    if not token:
                        break
                else:
                    raise ValueError("too many objects")
                return {"exists": True, "resource": {"objects": rows}}
            if kind in ("alert-policy", "alert-channel", "metric-descriptor"):
                from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_messages as m
                properties.VALUES.api_endpoint_overrides.monitoring.Set("https://monitoring.googleapis.com/")
                c = client("monitoring", "v3")
                if kind == "alert-policy":
                    return found(c.projects_alertPolicies.Get(m.MonitoringProjectsAlertPoliciesGetRequest(name=name)))
                if kind == "alert-channel":
                    return found(c.projects_notificationChannels.Get(m.MonitoringProjectsNotificationChannelsGetRequest(name=name)))
                return found(c.projects_metricDescriptors.Get(m.MonitoringProjectsMetricDescriptorsGetRequest(name=name)))
            from googlecloudsdk.generated_clients.apis.storagetransfer.v1 import storagetransfer_v1_messages as m
            properties.VALUES.api_endpoint_overrides.transfer.Set("https://storagetransfer.googleapis.com/")
            return found(client("storagetransfer", "v1").transferJobs.Get(m.StoragetransferTransferJobsGetRequest(jobName=name, projectId=project)))
        except exceptions.HttpError as error:
            if error.status_code == 404:
                return {"exists": False, "resource": None}
            raise


def main():
    try:
        root, text = sys.argv[1:]
        print(json.dumps(observe(root, json.loads(text)), sort_keys=True))
    except Exception:
        sys.stderr.write("teardown observation failed\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
