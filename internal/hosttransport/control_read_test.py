# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
import copy
import importlib.util
import io
import json
import subprocess
from pathlib import Path
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("control_read", Path(__file__).with_name("control_read.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
TARGET = {"control": {"project": "example-project", "projectNumber": "123456789", "environment": "example-env",
                     "bucket": "example-control", "bucketGeneration": "12345", "bucketCreatedAt": "2026-01-01T00:00:00Z"},
          "instanceId": "98765", "instance": "example-vm", "zone": "us-central1-a",
          "serviceAccount": "example-host@example-project.iam.gserviceaccount.com"}

class Response:
    status = 200
    headers = {"Metadata-Flavor": "Google"}
    def __init__(self, data): self.data = data.encode()
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self, count): return self.data[:count]

class Provider:
    def __init__(self, fault=""):
        self.fault, self.calls, self.buckets = fault, [], 0
    def open(self, request, timeout):
        self.calls.append(request.full_url)
        assert request.method == "GET" and timeout == 10
        if request.full_url.startswith("http://169.254.169.254/computeMetadata/v1/"):
            assert request.headers == {"Metadata-flavor": "Google"}
            path = request.full_url.split("/v1/", 1)[1]
            values = {"instance/id": "98765", "instance/name": "example-vm", "project/project-id": "example-project",
                      "project/numeric-project-id": "123456789", "instance/zone": "projects/123456789/zones/us-central1-a",
                      "instance/service-accounts/default/email": TARGET["serviceAccount"],
                      "instance/service-accounts/default/token": json.dumps({"access_token": "synthetic-secret", "expires_in": 300, "token_type": "Bearer"})}
            result = Response(values[path])
            if self.fault == path: result.data = b"wrong"
            if self.fault == "metadata-header": result.headers = {}
            return result
        assert request.headers == {"Authorization": "Bearer synthetic-secret"}
        assert request.full_url.startswith("https://storage.googleapis.com/storage/v1/b/example-control")
        if "/o/" in request.full_url:
            assert "/o/locks%2Fexample-env.json?fields=bucket,name,generation,size" in request.full_url
            if self.fault == "denied": raise RuntimeError("synthetic-secret must not be printed")
            value = {"bucket": "example-control", "name": "locks/example-env.json", "generation": "777", "size": "1320"}
            if self.fault == "wrong-object": value["name"] = "locks/other.json"
            if self.fault == "object-generation": value["generation"] = "0"
            if self.fault == "large-lock": value["size"] = "16385"
            if self.fault == "unknown": value["unexpected"] = True
            if self.fault == "duplicate": return Response('{"bucket":"wrong",' + json.dumps(value)[1:])
            if self.fault == "oversized": return Response("x" * 4097)
            return Response(json.dumps(value))
        self.buckets += 1
        value = {"name": "example-control", "projectNumber": "123456789", "generation": "12345", "timeCreated": "2026-01-01T00:00:00.000Z"}
        if self.fault == "bucket-replaced" and self.buckets == 2: value["generation"] = "54321"
        if self.fault == "wrong-project": value["projectNumber"] = "333"
        return Response(json.dumps(value))

class Tests(unittest.TestCase):
    def test_exact_host_and_bucket_read(self):
        provider = Provider()
        with mock.patch.object(module.urllib.request, "build_opener", return_value=provider):
            module.check(copy.deepcopy(TARGET))
        self.assertEqual(provider.buckets, 2)
        self.assertEqual(sum("/o/" in x for x in provider.calls), 1)

    def test_every_uncertain_read_refuses(self):
        faults = ["instance/id", "instance/name", "project/project-id", "project/numeric-project-id", "instance/zone",
                  "instance/service-accounts/default/email", "instance/service-accounts/default/token", "metadata-header",
                  "denied", "wrong-object", "object-generation", "large-lock", "unknown", "duplicate", "oversized",
                  "bucket-replaced", "wrong-project"]
        for fault in faults:
            with self.subTest(fault=fault), mock.patch.object(module.urllib.request, "build_opener", return_value=Provider(fault)):
                with self.assertRaises(Exception): module.check(copy.deepcopy(TARGET))

    def test_failure_never_exposes_provider_diagnostics(self):
        encoded = module.base64.b64encode(json.dumps(TARGET).encode()).decode()
        with mock.patch.object(module.sys, "argv", ["control-read", encoded]), mock.patch.object(module.sys, "stderr", new_callable=io.StringIO) as stderr, mock.patch.object(module.urllib.request, "build_opener", return_value=Provider("denied")):
            self.assertEqual(module.main(), 1)
            self.assertNotIn("synthetic-secret", stderr.getvalue())

    def test_failed_preflight_prevents_following_shell_command(self):
        program = module.base64.b64encode(Path(module.__file__).read_bytes()).decode()
        command = "/usr/bin/python3 -I -c 'import base64;exec(base64.b64decode(\"" + program + "\"))' e30= && printf host-command-started"
        result = subprocess.run(["/bin/sh", "-c", command], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"host control-object read refused; host command was not started\n")

    def test_redirect_is_never_followed(self):
        self.assertIsNone(module.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid"))

if __name__ == "__main__": unittest.main()
