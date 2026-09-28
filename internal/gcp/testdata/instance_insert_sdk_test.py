# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Offline VM insert request-shape check against the installed Cloud SDK."""
import contextlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = sys.argv.pop(1)
sys.path[:0] = [ROOT + "/lib/third_party", ROOT + "/lib"]
import httplib2
from googlecloudsdk.api_lib.util import apis
from googlecloudsdk.core import properties
from googlecloudsdk.core.credentials import creds_context_managers
from googlecloudsdk.generated_clients.apis.compute.v1 import compute_v1_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "instance_insert.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)

PROJECT = "example-project"
ZONE = "us-central1-a"
TARGET = dict(
    account="operator@example.invalid", project=PROJECT, zone=ZONE,
    requestId="11111111-2222-4333-8444-555555555555",
    body=dict(
        name="ctrldb-example-node", machineType=f"projects/{PROJECT}/zones/{ZONE}/machineTypes/e2-medium",
        canIpForward=False, deletionProtection=True, labels={"managed-by": "ctrldb"},
        tags={"items": ["ctrldb-example"]},
        disks=[
            dict(source=f"projects/{PROJECT}/zones/{ZONE}/disks/ctrldb-example-node-boot", deviceName="ctrldb-example-node-boot", boot=True, autoDelete=False, type="PERSISTENT", mode="READ_WRITE", interface="SCSI"),
            dict(source=f"projects/{PROJECT}/zones/{ZONE}/disks/ctrldb-example-data", deviceName="ctrldb-example-data", boot=False, autoDelete=False, type="PERSISTENT", mode="READ_WRITE", interface="SCSI"),
        ],
        networkInterfaces=[dict(network=f"projects/{PROJECT}/global/networks/ctrldb-example-vpc", subnetwork=f"projects/{PROJECT}/regions/us-central1/subnetworks/ctrldb-example-subnet", networkIP="10.40.0.5", stackType="IPV4_ONLY", accessConfigs=[])],
        metadata={"items": [dict(key="enable-oslogin", value="TRUE"), dict(key="block-project-ssh-keys", value="TRUE"), dict(key="disable-legacy-endpoints", value="TRUE"), dict(key="serial-port-enable", value="FALSE"), dict(key="startup-script", value="#!/bin/sh\nset -eu\numask 077\nexec /usr/bin/python3 -I - <<'CTRLDB_BOOTSTRAP_PY'\nprint(1)\nCTRLDB_BOOTSTRAP_PY\n")]},
        serviceAccounts=[dict(email=f"ctrldb-example-host@{PROJECT}.iam.gserviceaccount.com", scopes=["https://www.googleapis.com/auth/cloud-platform"])],
        scheduling=dict(automaticRestart=True, onHostMaintenance="MIGRATE", preemptible=False, provisioningModel="STANDARD"),
        shieldedInstanceConfig=dict(enableSecureBoot=True, enableVtpm=True, enableIntegrityMonitoring=True),
        reservationAffinity=dict(consumeReservationType="NO_RESERVATION"),
    ),
)


class HTTP:
    def __init__(self, status):
        self.calls = []
        self.status = status

    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, json.loads(body)))
        return httplib2.Response({"status": str(self.status), "content-type": "application/json"}), json.dumps(
            {"id": "3001", "name": "operation-example", "status": "RUNNING"} if self.status == 200 else
            {"error": {"code": self.status, "message": "synthetic failure"}}).encode()


class InstanceInsertSDKTest(unittest.TestCase):
    def run_bridge(self, status, numeric=False):
        target = json.loads(json.dumps(TARGET))
        if numeric:
            target.update(networkId="1001", subnetId="2001", bootDiskId="7101", dataDiskId="7102")
        http = HTTP(status)
        client = compute_v1_client.ComputeV1(get_credentials=False, http=http)
        with mock.patch.object(apis, "GetClientInstance", return_value=client) as get, mock.patch.object(
            creds_context_managers, "CredentialProvidersManager", return_value=contextlib.nullcontext()
        ):
            if status == 200:
                self.assertEqual(json.loads(bridge.insert(ROOT, target)), {"id": "3001", "name": "operation-example", "status": "RUNNING"})
            else:
                with self.assertRaises(Exception):
                    bridge.insert(ROOT, target)
            get.assert_called_once_with("compute", "v1", http_timeout_sec=20, skip_activation_prompt=True)
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(len(http.calls), 1)
        uri, method, body = http.calls[0]
        self.assertEqual(uri.split("?")[0], f"https://compute.googleapis.com/compute/v1/projects/{PROJECT}/zones/{ZONE}/instances")
        self.assertEqual(method, "POST")
        expected = json.loads(json.dumps(TARGET["body"]))
        expected["networkInterfaces"][0].pop("accessConfigs")
        if numeric:
            expected["disks"][0]["source"] = f"projects/{PROJECT}/zones/{ZONE}/disks/7101"
            expected["disks"][1]["source"] = f"projects/{PROJECT}/zones/{ZONE}/disks/7102"
            expected["networkInterfaces"][0]["network"] = f"projects/{PROJECT}/global/networks/1001"
            expected["networkInterfaces"][0]["subnetwork"] = f"projects/{PROJECT}/regions/us-central1/subnetworks/2001"
        # The generated SDK omits an empty repeated field. Compute's REST
        # contract treats no accessConfigs as no external IPv4 access.
        self.assertEqual(body, expected)
        self.assertNotIn("accessConfigs", body["networkInterfaces"][0])
        self.assertNotIn("ipv6AccessConfigs", body["networkInterfaces"][0])
        from urllib.parse import parse_qs, urlsplit
        self.assertEqual(parse_qs(urlsplit(uri).query)["requestId"], [TARGET["requestId"]])

    def test_original_numeric_attachment_request(self):
        self.run_bridge(200, numeric=True)

    def test_success_exact_vm_insert_request(self):
        self.run_bridge(200)
        self.assertEqual(properties.VALUES.core.account.Get(), TARGET["account"])
        self.assertEqual(properties.VALUES.core.project.Get(), PROJECT)
        self.assertEqual(properties.VALUES.api_endpoint_overrides.compute.Get(), "https://compute.googleapis.com/compute/v1/")
        self.assertFalse(properties.VALUES.core.log_http.GetBool())
        self.assertFalse(properties.VALUES.auth.disable_ssl_validation.GetBool())
        self.assertFalse(properties.VALUES.auth.impersonate_service_account.Get())

    def test_no_retry_on_denied_conflict_throttle_or_server_error(self):
        for status in (403, 409, 429, 500, 503):
            with self.subTest(status=status):
                self.run_bridge(status)


if __name__ == "__main__":
    unittest.main()
