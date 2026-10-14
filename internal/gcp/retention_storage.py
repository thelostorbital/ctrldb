# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read original bucket identity, all object versions and retention protections."""
import datetime
import json
import re
import sys

DECIMAL = re.compile(r"^[1-9][0-9]{0,19}$")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
MAX_OBJECTS = 10000


def strict_json(value):
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = item
        return result
    def reject(_):
        raise ValueError("invalid JSON number")
    return json.loads(value, object_pairs_hook=pairs, parse_constant=reject)


def stamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", value):
        raise ValueError("invalid time")
    whole, _, fraction = value[:-1].partition(".")
    seconds = int(datetime.datetime.fromisoformat(whole).replace(tzinfo=datetime.timezone.utc).timestamp())
    return seconds * 1000000000 + int(fraction.ljust(9, "0"))


def validate(t):
    required = {"account", "project", "projectNumber", "bucket", "generation", "createdAt"}
    if set(t) - {"requireSoftDeleted"} != required or not all(isinstance(t[k], str) for k in required):
        raise ValueError("invalid target")
    if "requireSoftDeleted" in t and t["requireSoftDeleted"] is not True:
        raise ValueError("invalid completeness requirement")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+%-]*@[A-Za-z0-9.-]+", t["account"]) or not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", t["project"]):
        raise ValueError("invalid account or project")
    if not BUCKET.fullmatch(t["bucket"]) or not DECIMAL.fullmatch(t["generation"]) or not DECIMAL.fullmatch(t["projectNumber"]):
        raise ValueError("invalid identity")
    stamp(t["createdAt"])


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



def bucket_projection(raw, target):
    if raw.get("name") != target["bucket"] or str(raw.get("generation")) != target["generation"] or str(raw.get("projectNumber")) != target["projectNumber"] or stamp(raw.get("timeCreated")) != stamp(target["createdAt"]):
        raise ValueError("bucket identity changed")
    if not DECIMAL.fullmatch(str(raw.get("metageneration", ""))) or not isinstance(raw.get("location"), str):
        raise ValueError("invalid bucket metadata")
    if raw.get("hierarchicalNamespace", {}).get("enabled") or raw.get("autoclass", {}).get("enabled"):
        raise ValueError("unsupported bucket shape")
    soft = raw.get("softDeletePolicy", {})
    if set(soft) - {"retentionDurationSeconds", "effectiveTime"}:
        raise ValueError("unknown soft delete policy")
    duration = soft.get("retentionDurationSeconds", "0")
    if not isinstance(duration, str) or not re.fullmatch(r"0|[1-9][0-9]{0,9}", duration):
        raise ValueError("invalid soft delete duration")
    retention = raw.get("retentionPolicy", {})
    if set(retention) - {"retentionPeriod", "effectiveTime", "isLocked"}:
        raise ValueError("unknown retention policy")
    if retention:
        if not DECIMAL.fullmatch(str(retention.get("retentionPeriod", ""))) or not isinstance(retention.get("isLocked", False), bool):
            raise ValueError("invalid bucket retention")
        stamp(retention.get("effectiveTime"))
    return dict(name=raw["name"], generation=str(raw["generation"]), projectNumber=str(raw["projectNumber"]), metageneration=str(raw["metageneration"]), createdAt=raw["timeCreated"], location=raw["location"].lower(), storageClass=raw.get("storageClass"), versioning=raw.get("versioning", {}).get("enabled", False), softDeleteSeconds=duration, retentionPolicy=retention, objectRetentionEnabled=raw.get("objectRetention", {}).get("mode") == "Enabled")


def object_projection(raw, bucket, soft):
    if raw.get("bucket") != bucket or not isinstance(raw.get("name"), str) or not 0 < len(raw["name"].encode()) <= 1024:
        raise ValueError("foreign or invalid object")
    for field in ("generation", "metageneration"):
        if not DECIMAL.fullmatch(str(raw.get(field, ""))):
            raise ValueError("invalid object identity")
    if not isinstance(raw.get("size"), str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", raw["size"]):
        raise ValueError("invalid size")
    stamp(raw.get("timeCreated"))
    for field in ("timeDeleted", "softDeleteTime", "hardDeleteTime", "retentionExpirationTime"):
        if raw.get(field):
            stamp(raw[field])
    if soft != bool(raw.get("softDeleteTime")) or soft != bool(raw.get("hardDeleteTime")):
        raise ValueError("inconsistent deletion state")
    for field in ("temporaryHold", "eventBasedHold"):
        if not isinstance(raw.get(field, False), bool):
            raise ValueError("invalid hold")
    retention = raw.get("retention", {})
    if set(retention) - {"mode", "retainUntilTime"} or (retention and retention.get("mode") not in ("Locked", "Unlocked")):
        raise ValueError("unknown object retention")
    if retention:
        stamp(retention.get("retainUntilTime"))
    result = {key: raw.get(key, "") for key in ("name", "size", "crc32c", "generation", "metageneration", "timeCreated", "storageClass", "timeDeleted", "softDeleteTime", "hardDeleteTime", "retentionExpirationTime")}
    result.update(temporaryHold=raw.get("temporaryHold", False), eventBasedHold=raw.get("eventBasedHold", False), retention=retention)
    return result


def observe(root, target):
    validate(target)
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
    configure(properties, target)
    with CredentialProvidersManager():
        client = apis.GetClientInstance("storage", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        def bucket():
            with client.JsonResponseModel():
                raw = strict_json(client.buckets.Get(m.StorageBucketsGetRequest(bucket=target["bucket"])))
            return bucket_projection(raw, target)
        before = bucket()
        objects, identities = [], set()
        # A disabled soft-delete policy cannot certify absence of older soft
        # deleted generations. Normal previews report that scope as unknown.
        # Cost admission requests a successful listing regardless of policy;
        # unsupported/denied requests fail without a zero-byte fallback.
        soft_complete = int(before["softDeleteSeconds"]) > 0 or target.get("requireSoftDeleted", False)
        for soft in ([False, True] if soft_complete else [False]):
            token, seen = None, set()
            for _ in range(32):
                request = m.StorageObjectsListRequest(bucket=target["bucket"], maxResults=1000, pageToken=token, versions=not soft, softDeleted=soft)
                with client.JsonResponseModel():
                    page = strict_json(client.objects.List(request))
                if set(page) - {"kind", "items", "nextPageToken"}:
                    raise ValueError("unexpected listing")
                for item in page.get("items", []):
                    obj = object_projection(item, target["bucket"], soft)
                    identity = (obj["name"], obj["generation"])
                    if identity in identities or len(objects) >= MAX_OBJECTS:
                        raise ValueError("duplicate generation or listing limit")
                    identities.add(identity)
                    objects.append(obj)
                token = page.get("nextPageToken")
                if not token:
                    break
                if not isinstance(token, str) or len(token) > 4096 or token in seen:
                    raise ValueError("invalid page token")
                seen.add(token)
            else:
                raise ValueError("page limit")
        if bucket() != before:
            raise ValueError("bucket changed during inventory")
        objects.sort(key=lambda o: (o["name"], int(o["generation"])))
        return json.dumps(dict(target, schema="RetentionStorageV1", observedBucket=before, objects=objects, softDeletedComplete=soft_complete), sort_keys=True, separators=(",", ":"))


if __name__ == "__main__":
    try:
        root, text = sys.argv[1:]
        print(observe(root, strict_json(text)))
    except Exception:
        sys.stderr.write("retention storage observation unavailable\n")
        sys.exit(1)
