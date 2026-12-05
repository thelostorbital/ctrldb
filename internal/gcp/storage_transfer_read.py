# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read-only DR copy observations: the Storage Transfer agent, the transfer
identity's IAM policy, one transfer job or operation, or one object prefix."""
import json
import re
import sys

JOB = re.compile(r"^transferJobs/ctrldb-[a-z0-9-]{1,90}$")
OPERATION = re.compile(r"^transferOperations/[A-Za-z0-9._-]{1,200}$")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
PREFIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,510}/$")
UNIQUE = re.compile(r"^[0-9]{10,30}$")
MAX_OBJECTS = 20000


def configure(properties, target):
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
    properties.VALUES.api_endpoint_overrides.transfer.Set("https://storagetransfer.googleapis.com/")
    properties.VALUES.api_endpoint_overrides.iam.Set("https://iam.googleapis.com/")
    properties.VALUES.api_endpoint_overrides.storage.Set("https://storage.googleapis.com/storage/v1/")


def observe(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding

    kind = target["kind"]
    valid = {
        "agent": lambda: "name" not in target and "prefix" not in target,
        "identity-policy": lambda: bool(UNIQUE.match(target.get("name", ""))),
        "job": lambda: bool(JOB.match(target.get("name", ""))),
        "operation": lambda: bool(OPERATION.match(target.get("name", ""))),
        "objects": lambda: bool(BUCKET.match(target.get("name", ""))) and bool(PREFIX.match(target.get("prefix", ""))) and ".." not in target["prefix"].split("/"),
    }
    if kind not in valid or not valid[kind]():
        raise ValueError("unsupported observation")
    configure(properties, target)
    result = dict(target, schema="StorageTransferReadV1")
    with CredentialProvidersManager():
        if kind in ("agent", "job", "operation"):
            from googlecloudsdk.generated_clients.apis.storagetransfer.v1 import storagetransfer_v1_messages as m
            client = apis.GetClientInstance("storagetransfer", "v1", http_timeout_sec=20, skip_activation_prompt=True)
            client.num_retries = 0
            if kind == "agent":
                raw = client.googleServiceAccounts.Get(m.StoragetransferGoogleServiceAccountsGetRequest(projectId=target["project"]))
                reply = json.loads(encoding.MessageToJson(raw))
                if set(reply) - {"accountEmail", "subjectId"}:
                    raise ValueError("unexpected agent shape")
                result["agent"] = reply
            elif kind == "job":
                from apitools.base.py import exceptions
                try:
                    raw = client.transferJobs.Get(m.StoragetransferTransferJobsGetRequest(jobName=target["name"], projectId=target["project"]))
                    result["job"] = json.loads(encoding.MessageToJson(raw))
                except exceptions.HttpNotFoundError:
                    # Only an explicit 404 for this exact name is absence.
                    result["job"] = None
            else:
                raw = client.transferOperations.Get(m.StoragetransferTransferOperationsGetRequest(name=target["name"]))
                result["operation"] = json.loads(encoding.MessageToJson(raw))
        elif kind == "identity-policy":
            from googlecloudsdk.generated_clients.apis.iam.v1 import iam_v1_messages as m
            client = apis.GetClientInstance("iam", "v1", http_timeout_sec=20, skip_activation_prompt=True)
            client.num_retries = 0
            request = m.IamProjectsServiceAccountsGetIamPolicyRequest(resource="projects/" + target["project"] + "/serviceAccounts/" + target["name"], options_requestedPolicyVersion=3)
            result["policy"] = json.loads(encoding.MessageToJson(client.projects_serviceAccounts.GetIamPolicy(request)))
        else:
            from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
            bucket, prefix = target["name"], target["prefix"]
            client = apis.GetClientInstance("storage", "v1", http_timeout_sec=20, skip_activation_prompt=True)
            client.num_retries = 0
            objects, token, seen = [], None, set()
            while True:
                request = m.StorageObjectsListRequest(bucket=bucket, prefix=prefix, pageToken=token, maxResults=1000)
                page = json.loads(encoding.MessageToJson(client.objects.List(request)))
                for item in page.get("items", []):
                    if not item.get("name", "").startswith(prefix) or not item.get("crc32c") or "size" not in item or not item.get("timeCreated"):
                        raise ValueError("unexpected object")
                    objects.append(dict(name=item["name"], size=str(item["size"]), crc32c=item["crc32c"], created=item["timeCreated"]))
                    if len(objects) > MAX_OBJECTS:
                        raise ValueError("object limit")
                token = page.get("nextPageToken")
                if not token:
                    break
                if token in seen:
                    raise ValueError("invalid pagination")
                seen.add(token)
            objects.sort(key=lambda x: x["name"])
            result["objects"] = objects
    return json.dumps(result, sort_keys=True, separators=(",", ":"))


def main():
    try:
        root, text = sys.argv[1:]
        print(observe(root, json.loads(text)))
    except Exception:
        sys.stderr.write("storage transfer observation unavailable\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
