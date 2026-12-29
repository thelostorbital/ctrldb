# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Fixed regional OS Login signing bridge; never imports a persistent SSH key."""

import json
import sys


def sign(root, target):
    sys.path[:0] = [root + "/lib/third_party", root + "/lib"]
    from googlecloudsdk.core import properties
    from googlecloudsdk.core.credentials.creds_context_managers import CredentialProvidersManager
    from googlecloudsdk.api_lib.util import apis
    from googlecloudsdk.generated_clients.apis.oslogin.v1beta import oslogin_v1beta_messages as m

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
    properties.VALUES.api_endpoint_overrides.oslogin.Set("https://oslogin.googleapis.com/")
    body = m.GoogleCloudOsloginControlplaneRegionalV1betaSignSshPublicKeyRequest(
        sshPublicKey=target["publicKey"],
        serviceAccount=target["serviceAccount"],
        computeInstance="projects/{project}/zones/{zone}/instances/{instanceId}".format(**target),
    )
    request = m.OsloginProjectsLocationsSignSshPublicKeyRequest(
        parent="projects/{project}/locations/{region}".format(**target),
        googleCloudOsloginControlplaneRegionalV1betaSignSshPublicKeyRequest=body,
    )
    with CredentialProvidersManager():
        client = apis.GetClientInstance("oslogin", "v1beta", http_timeout_sec=20, skip_activation_prompt=True)
        client.num_retries = 0
        result = client.projects_locations.SignSshPublicKey(request)
    return {"signedSshPublicKey": result.signedSshPublicKey}


def main():
    try:
        root, text = sys.argv[1:]
        print(json.dumps(sign(root, json.loads(text)), separators=(",", ":")))
    except Exception:
        # No provider diagnostic or certificate is printed on failure. A lost
        # response is ambiguous: the controller must not automatically retry.
        sys.stderr.write("OS Login certificate issuance failed; investigate before retrying\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
