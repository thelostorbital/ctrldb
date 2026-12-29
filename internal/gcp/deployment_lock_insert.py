# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Conditional lock/initial-policy upload; caller owns admission and durable intent."""
import base64
import io
import json
import socket
import ssl
import sys


def failure_diagnostic(error):
    """Closed diagnostic vocabulary; never stringify provider exceptions."""
    category, status = "unknown", 0
    # SDK imports can themselves fail. Only inspect classes already loaded by
    # this invocation; diagnostics must not perform authentication or I/O.
    def matches(module, name):
        cls = getattr(sys.modules.get(module), name, None)
        return isinstance(cls, type) and isinstance(error, cls)

    if matches("apitools.base.py.exceptions", "HttpError"):
        category = "http"
        try:
            value = error.status_code
            if type(value) is int and 100 <= value <= 599:
                status = value
        except Exception:
            pass
    elif isinstance(error, TimeoutError):
        category = "timeout"
    elif isinstance(error, ssl.SSLError):
        category = "tls"
    elif isinstance(error, socket.gaierror):
        category = "dns"
    elif isinstance(error, ConnectionError):
        category = "connection"
    elif matches("google.auth.exceptions", "GoogleAuthError") or matches(
            "oauth2client.client", "Error"):
        category = "credentials"
    elif matches("apitools.base.py.exceptions", "CommunicationError"):
        category = "sdk-communication"
    elif isinstance(error, ImportError):
        category = "sdk-import"
    elif isinstance(error, OSError):
        category = "os"
    elif isinstance(error, (ValueError, TypeError, KeyError)):
        category = "invalid-data"
    return {"schema": "DeploymentObjectWriteFailureV1", "category": category,
            "httpStatus": status, "outcome": "unknown"}


def insert(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.storage.v1 import storage_v1_messages as m
    from apitools.base.py import encoding, transfer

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
    content = base64.b64decode(target["content"], validate=True)
    if not content or len(content) > 32768:
        raise ValueError("invalid object content size")
    upload = transfer.Upload.FromStream(io.BytesIO(content), "application/json",
                                        total_size=len(content), num_retries=0)
    upload.strategy = transfer.SIMPLE_UPLOAD
    request = m.StorageObjectsInsertRequest(
        bucket=target["bucket"], name=target["object"],
        ifGenerationMatch=target["expectedGeneration"],
        object=m.Object(contentType="application/json", crc32c=target["crc32c"]))
    with CredentialProvidersManager():
        client = apis.GetClientInstance("storage", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        result = client.objects.Insert(request, upload=upload, global_params=m.StandardQueryParameters(
            fields="bucket,name,generation,metageneration,size,crc32c,timeCreated,contentType"))
    return encoding.MessageToJson(result)


def main():
    try:
        root, text = sys.argv[1:]
        print(insert(root, json.loads(text)))
    except Exception as error:
        # The caller journals stdout before testing transport success. This is
        # diagnostic evidence only: exit remains nonzero, with no write retry.
        print(json.dumps(failure_diagnostic(error), sort_keys=True))
        sys.stderr.write("object write outcome unknown; investigate before retrying\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
