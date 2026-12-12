# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read only live objects under one recovery prefix in the original bucket."""
import base64
import datetime
import json
import re
import sys

DECIMAL = re.compile(r"^[1-9][0-9]{0,19}$")
PREFIX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,510}/$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
MAX_OBJECTS = 20000
MAX_PAGES = MAX_OBJECTS + 1


def strict_json(value):
    def pairs(items):
        result = {}
        for key, item in items:
            if key in result:
                raise ValueError("duplicate field")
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


def decimal(value):
    return isinstance(value, str) and bool(DECIMAL.fullmatch(value)) and int(value) <= 18446744073709551615


def validate(t):
    if set(t) != {"account", "project", "projectNumber", "bucket", "generation", "createdAt", "prefix"} or not all(isinstance(v, str) for v in t.values()):
        raise ValueError("invalid target")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+%-]*@[A-Za-z0-9.-]+", t["account"]) or not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", t["project"]):
        raise ValueError("invalid scope")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]", t["bucket"]) or not decimal(t["generation"]) or not decimal(t["projectNumber"]):
        raise ValueError("invalid identity")
    if not PREFIX.fullmatch(t["prefix"]) or ".." in t["prefix"].split("/"):
        raise ValueError("invalid prefix")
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
            params = m.StandardQueryParameters(fields="name,projectNumber,generation,metageneration,timeCreated")
            with client.JsonResponseModel():
                raw = strict_json(client.buckets.Get(m.StorageBucketsGetRequest(bucket=target["bucket"]), global_params=params))
            if set(raw) != {"name", "projectNumber", "generation", "metageneration", "timeCreated"} or raw["name"] != target["bucket"] or raw["projectNumber"] != target["projectNumber"] or raw["generation"] != target["generation"] or stamp(raw["timeCreated"]) != stamp(target["createdAt"]) or not decimal(raw["metageneration"]):
                raise ValueError("bucket changed")
            return dict(name=raw["name"], projectNumber=raw["projectNumber"], generation=raw["generation"], metageneration=raw["metageneration"], createdAt=raw["timeCreated"])
        before = bucket()
        objects, names, tokens, token = [], set(), set(), None
        for _ in range(MAX_PAGES):
            request = m.StorageObjectsListRequest(bucket=target["bucket"], prefix=target["prefix"], maxResults=1000, pageToken=token, versions=False, softDeleted=False)
            params = m.StandardQueryParameters(fields="items(bucket,name,size,crc32c,generation,timeCreated),nextPageToken")
            with client.JsonResponseModel():
                page = strict_json(client.objects.List(request, global_params=params))
            if set(page) - {"items", "nextPageToken"} or not isinstance(page.get("items", []), list):
                raise ValueError("invalid listing")
            for obj in page.get("items", []):
                if set(obj) != {"bucket", "name", "size", "crc32c", "generation", "timeCreated"} or obj["bucket"] != target["bucket"] or not isinstance(obj["name"], str) or not NAME.fullmatch(obj["name"]) or len(obj["name"]) > 1024 or not obj["name"].startswith(target["prefix"]) or ".." in obj["name"].split("/") or not decimal(obj["generation"]):
                    raise ValueError("invalid live object")
                if not isinstance(obj["size"], str) or not re.fullmatch(r"0|[1-9][0-9]{0,18}", obj["size"]) or int(obj["size"]) > 9223372036854775807:
                    raise ValueError("invalid size")
                crc = base64.b64decode(obj["crc32c"], validate=True)
                if len(crc) != 4 or base64.b64encode(crc).decode() != obj["crc32c"] or stamp(obj["timeCreated"]) < stamp(before["createdAt"]):
                    raise ValueError("invalid object metadata")
                if obj["name"] in names or len(objects) >= MAX_OBJECTS:
                    raise ValueError("duplicate name or object limit")
                names.add(obj["name"])
                objects.append(obj)
            token = page.get("nextPageToken", "")
            if not isinstance(token, str) or len(token) > 4096 or (token and token in tokens):
                raise ValueError("invalid page token")
            if not token:
                break
            tokens.add(token)
        else:
            raise ValueError("page limit")
        if bucket() != before:
            raise ValueError("bucket changed during listing")
        objects.sort(key=lambda obj: obj["name"])
        return json.dumps(dict(target, schema="GrowthRecoveryStorageV1", observedBucket=before, objects=objects), sort_keys=True, separators=(",", ":"))


if __name__ == "__main__":
    try:
        root, text = sys.argv[1:]
        print(observe(root, strict_json(text)))
    except Exception:
        sys.stderr.write("recovery storage observation unavailable\n")
        sys.exit(1)
