# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read-only: the state of a fixed service list, or one Service Usage operation."""
import json
import re
import sys

SERVICE = re.compile(r"^[a-z][a-z0-9-]{0,62}\.googleapis\.com$")
OPERATION = re.compile(r"^operations/[A-Za-z0-9._-]{1,200}$")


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
    properties.VALUES.api_endpoint_overrides.serviceusage.Set("https://serviceusage.googleapis.com/")


def observe(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.serviceusage.v1 import serviceusage_v1_messages as m
    from apitools.base.py import encoding

    services, operation = target.get("services"), target.get("operation")
    if (services is None) == (operation is None):
        raise ValueError("exactly one of services or operation")
    if services is not None and (not 1 <= len(services) <= 20 or len(set(services)) != len(services) or not all(SERVICE.match(s) for s in services)):
        raise ValueError("invalid service list")
    if operation is not None and not OPERATION.match(operation):
        raise ValueError("invalid operation")
    configure(properties, target)
    parent = "projects/" + target["projectNumber"]
    result = dict(target, schema="ServiceUsageV1")
    with CredentialProvidersManager():
        client = apis.GetClientInstance("serviceusage", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        if services is not None:
            request = m.ServiceusageServicesBatchGetRequest(parent=parent, names=[parent + "/services/" + s for s in services])
            raw = json.loads(encoding.MessageToJson(client.services.BatchGet(request)))
            states = {}
            for item in raw.get("services", []):
                name, state = item.get("name", ""), item.get("state")
                service = name.rsplit("/", 1)[-1]
                if name != parent + "/services/" + service or service not in services or service in states or state not in ("ENABLED", "DISABLED"):
                    raise ValueError("unexpected service state")
                states[service] = state
            if sorted(states) != sorted(services):
                raise ValueError("incomplete service states")
            result["states"] = states
        else:
            raw = json.loads(encoding.MessageToJson(client.operations.Get(m.ServiceusageOperationsGetRequest(name=operation))))
            if raw.get("name") != operation:
                raise ValueError("foreign operation")
            result["done"] = bool(raw.get("done", False))
            result["failed"] = "error" in raw
    return json.dumps(result, sort_keys=True, separators=(",", ":"))


def main():
    try:
        root, text = sys.argv[1:]
        print(observe(root, json.loads(text)))
    except Exception:
        sys.stderr.write("service usage observation unavailable\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
