# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Fixed protected backup storage mutation: one tag, bucket, policy or binding; no retries."""
import json
import sys


def insert(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding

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
    kind, body = target["kind"], target["body"]
    if kind in ("backup-tag-key", "backup-tag-home", "backup-tag-dr", "backup-tag-binding", "dr-backup-tag-binding"):
        from googlecloudsdk.generated_clients.apis.cloudresourcemanager.v3 import cloudresourcemanager_v3_messages as m
        service, version = "cloudresourcemanager", "v3"
        endpoint = "https://cloudresourcemanager.googleapis.com/"
        if kind.endswith("tag-binding"):
            # Regional resources require the location-specific Tags endpoint.
            endpoint = "https://" + target["location"] + "-cloudresourcemanager.googleapis.com/"
        properties.VALUES.api_endpoint_overrides.cloudresourcemanager.Set(endpoint)
        if kind == "backup-tag-key":
            request = m.CloudresourcemanagerTagKeysCreateRequest(tagKey=encoding.JsonToMessage(m.TagKey, json.dumps(body)))
        elif kind.endswith("tag-binding"):
            request = m.CloudresourcemanagerTagBindingsCreateRequest(tagBinding=encoding.JsonToMessage(m.TagBinding, json.dumps(body)))
        else:
            request = m.CloudresourcemanagerTagValuesCreateRequest(tagValue=encoding.JsonToMessage(m.TagValue, json.dumps(body)))
    elif kind in ("backup", "dr-backup", "backup-iam", "dr-backup-iam"):
        from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
        service, version = "storage", "v1"
        properties.VALUES.api_endpoint_overrides.storage.Set("https://storage.googleapis.com/storage/v1/")
        if kind.endswith("-iam"):
            request = m.StorageBucketsSetIamPolicyRequest(bucket=target["bucket"], policy=encoding.JsonToMessage(m.Policy, json.dumps(body)))
        else:
            request = m.StorageBucketsInsertRequest(project=target["project"], bucket=encoding.JsonToMessage(m.Bucket, json.dumps(body)), enableObjectRetention=False)
    elif kind in ("backup-deny", "dr-backup-deny"):
        from googlecloudsdk.generated_clients.apis.iam.v2 import iam_v2_messages as m
        service, version = "iam", "v2"
        properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
        request = m.IamPoliciesCreatePolicyRequest(parent=target["parent"], policyId=target["policyId"], googleIamV2Policy=encoding.JsonToMessage(m.GoogleIamV2Policy, json.dumps(body)))
    else:
        raise ValueError("unsupported kind")
    with CredentialProvidersManager():
        client = apis.GetClientInstance(service, version, http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        if kind == "backup-tag-key":
            result = client.tagKeys.Create(request)
        elif kind.endswith("tag-binding"):
            result = client.tagBindings.Create(request)
        elif kind in ("backup-tag-home", "backup-tag-dr"):
            result = client.tagValues.Create(request)
        elif kind.endswith("-iam"):
            result = client.buckets.SetIamPolicy(request)
        elif kind in ("backup", "dr-backup"):
            fields = "name,projectNumber,generation,metageneration,timeCreated,updated,location,locationType,storageClass,etag,iamConfiguration,versioning,softDeletePolicy,lifecycle,retentionPolicy,defaultEventBasedHold,hierarchicalNamespace,autoclass,billing,encryption,objectRetention,softDeleteTime,hardDeleteTime"
            # The proto decoder rounds date-time fields to microseconds. Keep
            # provider JSON intact for exact creation-time identity binding.
            with client.JsonResponseModel():
                return client.buckets.Insert(request, global_params=m.StandardQueryParameters(fields=fields))
        else:
            result = client.policies.CreatePolicy(request)
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(insert(root, json.loads(text)))
    except Exception:
        sys.stderr.write("backup storage mutation outcome unknown; preserve records and investigate\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
