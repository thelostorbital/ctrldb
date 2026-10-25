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
        # One small, pinned lock record, with no transfer subprocess or retry.
        # The caller independently verifies metadata, size, CRC32C and schema.
        import io
        from apitools.base.py import transfer
        class BoundedLockStream(io.BytesIO):
            def write(self, data):
                if self.tell() + len(data) > 32768:
                    raise ValueError("lock byte bound exceeded")
                return super().write(data)
        stream = BoundedLockStream()
        download = transfer.Download.FromStream(stream, auto_transfer=False,
            chunksize=32768, num_retries=0)
        client.objects.Get(m.StorageObjectsGetRequest(bucket=target["bucket"],
            object=target["object"], generation=int(target["generation"])), download=download)
        download.StreamInChunks()
        data = stream.getvalue()
        if not data:
            raise ValueError("empty lock")
        sys.stdout.buffer.write(data)
except Exception:
    sys.stderr.write("SDK lock read failed; no complete evidence available\n")
    sys.exit(1)
