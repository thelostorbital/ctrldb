# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

import json, sys
try:
    root, text = sys.argv[1:]
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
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
    properties.VALUES.api_endpoint_overrides.storage.Set("https://storage.googleapis.com/storage/v1/")
    with CredentialProvidersManager():
        client = apis.GetClientInstance("storage", "v1", http_timeout_sec=30, skip_activation_prompt=True)
        client.num_retries = 0
        if target["mode"] == "get":
            from apitools.base.py import exceptions
            try:
                item = client.objects.Get(m.StorageObjectsGetRequest(bucket=target["bucket"], object=target["object"]))
            except exceptions.HttpError as error:
                if error.status_code != 404:
                    raise
                item = None
            if item is None:
                print("[]")
            else:
                from apitools.base.py import encoding
                wire = json.loads(encoding.MessageToJson(item))
                print(json.dumps([dict(bucket=wire.get("bucket"), name=wire.get("name"), generation=wire.get("generation"),
                    metageneration=wire.get("metageneration"), size=wire.get("size"), crc32c_hash=wire.get("crc32c"), timeCreated=wire.get("timeCreated"))]))
        elif target["mode"] == "list":
            token = None
            seen = set()
            first = True
            sys.stdout.write("[")
            for page in range(10000):
                result = client.objects.List(m.StorageObjectsListRequest(bucket=target["bucket"],
                    prefix=target["prefix"], versions=False, maxResults=1000, pageToken=token))
                for item in result.items or []:
                    if not item.name or not item.name.startswith(target["prefix"]):
                        raise ValueError("invalid record name")
                    if not first:
                        sys.stdout.write(",")
                    sys.stdout.write(json.dumps(dict(name=item.name)))
                    first = False
                token = result.nextPageToken
                if not token:
                    break
                if token in seen:
                    raise ValueError("repeated page token")
                seen.add(token)
            else:
                raise ValueError("record page bound exceeded")
            sys.stdout.write("]\n")
        else:
            raise ValueError("unsupported read")
except Exception:
    sys.stderr.write("SDK record read failed; no complete evidence available\n")
    sys.exit(1)
