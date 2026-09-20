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
        if target["action"] == "configure" and target["seconds"] == 31536000:
            client.buckets.Patch(m.StorageBucketsPatchRequest(bucket=target["name"],
                ifMetagenerationMatch=target["metageneration"],
                bucketResource=m.Bucket(retentionPolicy=m.Bucket.RetentionPolicyValue(retentionPeriod=target["seconds"]))))
        elif target["action"] == "lock" and target["seconds"] == 0:
            client.buckets.LockRetentionPolicy(m.StorageBucketsLockRetentionPolicyRequest(
                bucket=target["name"], ifMetagenerationMatch=target["metageneration"]))
        else:
            raise ValueError("unsupported retention operation")
    print('{"completed":true}')
except Exception as error:
    try:
        conflict = getattr(error, "status_code", None) == 412
    except Exception:
        conflict = False
    if conflict:
        sys.stderr.write("SDK bucket retention HTTPError 412; investigate before retrying\n")
    else:
        sys.stderr.write("SDK bucket retention failed; investigate before retrying\n")
    sys.exit(1)
