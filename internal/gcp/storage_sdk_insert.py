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
    bucket = m.Bucket(name=target["name"], location=target["location"], storageClass="STANDARD",
        iamConfiguration=m.Bucket.IamConfigurationValue(publicAccessPrevention="enforced",
            uniformBucketLevelAccess=m.Bucket.IamConfigurationValue.UniformBucketLevelAccessValue(enabled=True)))
    bucket.labels = m.Bucket.LabelsValue(additionalProperties=[m.Bucket.LabelsValue.AdditionalProperty(key="ctrldb-operation", value=target["operationId"])])
    if target["softDeleteSeconds"]:
        bucket.softDeletePolicy = m.Bucket.SoftDeletePolicyValue(retentionDurationSeconds=target["softDeleteSeconds"])
    with CredentialProvidersManager():
        client = apis.GetClientInstance("storage", "v1", http_timeout_sec=30, skip_activation_prompt=True)
        client.num_retries = 0
        result = client.buckets.Insert(m.StorageBucketsInsertRequest(project=target["project"], bucket=bucket),
            global_params=m.StandardQueryParameters(fields="name,location,generation,metageneration,timeCreated,storageClass,iamConfiguration,versioning,softDeletePolicy"))
    value = {"name": result.name, "location": result.location, "generation": str(result.generation),
        "metageneration": str(result.metageneration), "creation_time": result.timeCreated.isoformat(),
        "default_storage_class": result.storageClass,
        "uniform_bucket_level_access": result.iamConfiguration.uniformBucketLevelAccess.enabled,
        "public_access_prevention": result.iamConfiguration.publicAccessPrevention,
        "versioning_enabled": bool(result.versioning and result.versioning.enabled)}
    if result.softDeletePolicy:
        value["soft_delete_policy"] = {"retentionDurationSeconds": str(result.softDeletePolicy.retentionDurationSeconds)}
    print(json.dumps([value], separators=(",", ":")))
except Exception:
    # Provider errors may contain credentials or HTTP material. Emit only a
    # fixed diagnostic; the parent retains hashes and an ambiguous outcome.
    sys.stderr.write("SDK bucket insert failed; investigate before retrying\n")
    sys.exit(1)
