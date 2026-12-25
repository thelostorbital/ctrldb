# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Bounded live and soft-deleted bucket inventory; never infers global availability."""
import json
import sys


def observe(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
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
    properties.VALUES.api_endpoint_overrides.storage.Set("https://storage.googleapis.com/storage/v1/")
    result = dict(target, schema="BucketNameInventoryV1", live=[], softDeleted=[])
    with CredentialProvidersManager():
        client = apis.GetClientInstance("storage", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        for deleted, key in ((False, "live"), (True, "softDeleted")):
            token = None
            seen_tokens = set()
            seen_ids = set()
            for _ in range(100):
                request = m.StorageBucketsListRequest(
                    project=target["project"], prefix=target["name"], softDeleted=deleted,
                    returnPartialSuccess=False, maxResults=100, pageToken=token)
                response = client.buckets.List(request, global_params=m.StandardQueryParameters(
                    fields="items(name,generation,projectNumber),nextPageToken,unreachable"))
                raw = json.loads(encoding.MessageToJson(response))
                if set(raw) - {"items", "nextPageToken", "unreachable"} or raw.get("unreachable"):
                    raise ValueError("incomplete inventory")
                for item in raw.get("items", []):
                    if set(item) != {"name", "generation", "projectNumber"}:
                        raise ValueError("incomplete identity")
                    if not item["name"].startswith(target["name"]):
                        raise ValueError("foreign prefix")
                    for field in ("generation", "projectNumber"):
                        value = str(item[field])
                        if not value.isascii() or not value.isdecimal() or int(value) <= 0 or str(int(value)) != value:
                            raise ValueError("invalid identity")
                        item[field] = value
                    if item["projectNumber"] != target["projectNumber"]:
                        raise ValueError("foreign project")
                    identity = (item["name"], item["generation"])
                    if identity in seen_ids:
                        raise ValueError("duplicate incarnation")
                    seen_ids.add(identity)
                    if item["name"] == target["name"]:
                        result[key].append(item)
                token = raw.get("nextPageToken")
                if not token:
                    break
                if not isinstance(token, str) or len(token) > 4096 or token in seen_tokens:
                    raise ValueError("invalid pagination")
                seen_tokens.add(token)
            else:
                raise ValueError("inventory page limit")
    # No partial output on any failure; an empty page is not terminal if it has
    # a continuation token. All pages of BOTH inventories must succeed.
    encoded = json.dumps(result)
    if len(encoded) > 65536:
        raise ValueError("inventory output limit")
    return encoded


def main():
    try:
        root, text = sys.argv[1:]
        print(observe(root, json.loads(text)))
    except Exception:
        sys.stderr.write("bucket inventory incomplete; no absence evidence available\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
