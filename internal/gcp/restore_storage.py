# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Restore-rehearsal storage: list one backup prefix, read one small object of
an exact generation, copy one exact generation server-side into an
operation-scoped bucket without ever overwriting an existing object, create
that plain deletable bucket, or grant only its restore identity objectAdmin."""
import base64
import io
import json
import re
import sys

BUCKET = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
PREFIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,510}/$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
GENERATION = re.compile(r"^[1-9][0-9]{0,19}$")
MAX_OBJECTS = 20000
MAX_READ = 1 << 20
MAX_REWRITE_CALLS = 64
COPY_BUCKET = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}-ctrldb-rst[0-9a-f]{8}$")
REGION = re.compile(r"^[a-z]+-[a-z]+[0-9]+$")
MEMBER = re.compile(r"^serviceAccount:ctrldb-(test-)?rst-[0-9a-f]{8}@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$")
LABEL = re.compile(r"^[a-z0-9_-]{1,63}$")
LEGACY = {"roles/storage.legacyBucketOwner", "roles/storage.legacyBucketReader", "roles/storage.legacyObjectOwner", "roles/storage.legacyObjectReader"}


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
    properties.VALUES.api_endpoint_overrides.storage.Set("https://storage.googleapis.com/storage/v1/")


def summary(item):
    if not item.get("crc32c") or "size" not in item or not GENERATION.match(str(item.get("generation", ""))):
        raise ValueError("unexpected object")
    return dict(bucket=item["bucket"], name=item["name"], size=str(item["size"]), crc32c=item["crc32c"], generation=str(item["generation"]), timeCreated=item["timeCreated"])


def valid(target):
    kind = target.get("kind")
    bucket, prefix, name = target.get("bucket", ""), target.get("prefix", ""), target.get("name", "")
    if kind == "bucket":
        labels = target.get("labels", {})
        return bool(COPY_BUCKET.match(bucket)) and bool(REGION.match(target.get("location", ""))) and isinstance(labels, dict) and len(labels) <= 8 and all(LABEL.match(k) and LABEL.match(v) for k, v in labels.items()) and set(target) == {"account", "project", "kind", "bucket", "location", "labels"}
    if kind == "grant":
        return bool(COPY_BUCKET.match(bucket)) and bool(MEMBER.match(target.get("member", ""))) and target["member"].endswith("@" + target["project"] + ".iam.gserviceaccount.com") and set(target) == {"account", "project", "kind", "bucket", "member"}
    if not BUCKET.match(bucket) or not PREFIX.match(prefix) or ".." in prefix.split("/"):
        return False
    if kind == "objects":
        return "name" not in target and "generation" not in target and "destination" not in target
    inside = len(name) <= 1024 and bool(NAME.match(name)) and name.startswith(prefix) and ".." not in name.split("/")
    if kind == "object":
        return inside and bool(GENERATION.match(target.get("generation", ""))) and "destination" not in target
    if kind == "copy":
        destination = target.get("destination", "")
        return inside and bool(GENERATION.match(target.get("generation", ""))) and bool(BUCKET.match(destination)) and destination != bucket
    return False


def observe(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from apitools.base.py import encoding, transfer

    if not valid(target):
        raise ValueError("unsupported restore storage request")
    configure(properties, target)
    kind, bucket = target["kind"], target["bucket"]
    result = dict(target, schema="RestoreStorageV1")
    with CredentialProvidersManager():
        from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
        client = apis.GetClientInstance("storage", "v1", http_timeout_sec=60, skip_activation_prompt=True)
        client.num_retries = 0
        if kind == "bucket":
            body = m.Bucket(name=bucket, location=target["location"].upper(), storageClass="STANDARD",
                            iamConfiguration=m.Bucket.IamConfigurationValue(uniformBucketLevelAccess=m.Bucket.IamConfigurationValue.UniformBucketLevelAccessValue(enabled=True), publicAccessPrevention="enforced"),
                            softDeletePolicy=m.Bucket.SoftDeletePolicyValue(retentionDurationSeconds=0),
                            labels=m.Bucket.LabelsValue(additionalProperties=[m.Bucket.LabelsValue.AdditionalProperty(key=k, value=v) for k, v in sorted(target["labels"].items())]))
            with client.JsonResponseModel():
                created = json.loads(client.buckets.Insert(m.StorageBucketsInsertRequest(project=target["project"], bucket=body)))
            if created.get("name") != bucket or not GENERATION.match(str(created.get("generation", ""))):
                raise ValueError("unexpected bucket")
            result["created"] = created
            return json.dumps(result, sort_keys=True, separators=(",", ":"))
        if kind == "grant":
            policy = json.loads(encoding.MessageToJson(client.buckets.GetIamPolicy(m.StorageBucketsGetIamPolicyRequest(bucket=bucket, optionsRequestedPolicyVersion=3))))
            bindings = policy.get("bindings", [])
            if not policy.get("etag") or any(b.get("role") not in LEGACY or b.get("condition") for b in bindings):
                raise ValueError("unexpected bucket policy")
            bindings = bindings + [dict(role="roles/storage.objectAdmin", members=[target["member"]])]
            wanted = dict(bindings=bindings, etag=policy["etag"], version=3)
            reply = client.buckets.SetIamPolicy(m.StorageBucketsSetIamPolicyRequest(bucket=bucket, policy=encoding.JsonToMessage(m.Policy, json.dumps(wanted))))
            result["policy"] = json.loads(encoding.MessageToJson(reply))
            return json.dumps(result, sort_keys=True, separators=(",", ":"))
        if kind == "objects":
            objects, token, seen = [], None, set()
            while True:
                request = m.StorageObjectsListRequest(bucket=bucket, prefix=target["prefix"], pageToken=token, maxResults=1000)
                with client.JsonResponseModel():
                    page = json.loads(client.objects.List(request))
                for item in page.get("items", []):
                    if item.get("bucket") != bucket or not item.get("name", "").startswith(target["prefix"]):
                        raise ValueError("unexpected object")
                    objects.append(summary(item))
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
        elif kind == "object":
            get = m.StorageObjectsGetRequest(bucket=bucket, object=target["name"], generation=int(target["generation"]))
            with client.JsonResponseModel():
                meta = summary(json.loads(client.objects.Get(get)))
            if meta["name"] != target["name"] or meta["generation"] != target["generation"] or int(meta["size"]) > MAX_READ:
                raise ValueError("unexpected object")
            stream = io.BytesIO()
            download = transfer.Download.FromStream(stream, auto_transfer=True, total_size=int(meta["size"]))
            client.objects.Get(m.StorageObjectsGetRequest(bucket=bucket, object=target["name"], generation=int(target["generation"])), download=download)
            data = stream.getvalue()
            if len(data) != int(meta["size"]):
                raise ValueError("short read")
            result["object"], result["content"] = meta, base64.b64encode(data).decode("ascii")
        else:
            token, calls, reply = None, 0, None
            while True:
                calls += 1
                if calls > MAX_REWRITE_CALLS:
                    raise ValueError("rewrite did not finish")
                # ifGenerationMatch=0 creates only: an existing object stops the copy.
                request = m.StorageObjectsRewriteRequest(sourceBucket=bucket, sourceObject=target["name"], sourceGeneration=int(target["generation"]), destinationBucket=target["destination"], destinationObject=target["name"], ifGenerationMatch=0, rewriteToken=token, object=m.Object())
                with client.JsonResponseModel():
                    reply = json.loads(client.objects.Rewrite(request))
                if reply.get("done"):
                    break
                token = reply.get("rewriteToken")
                if not token:
                    raise ValueError("rewrite without progress token")
            copied = summary(reply.get("resource", {}))
            if copied["bucket"] != target["destination"] or copied["name"] != target["name"]:
                raise ValueError("unexpected copy")
            result["copy"] = copied
    return json.dumps(result, sort_keys=True, separators=(",", ":"))


def main():
    try:
        root, text = sys.argv[1:]
        print(observe(root, json.loads(text)))
    except Exception:
        sys.stderr.write("restore storage request unavailable\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
