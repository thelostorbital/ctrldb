# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Execute the fixed SDK writer with synthetic failures; never contact GCP."""
import contextlib
import io
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

SOURCE = (Path(__file__).resolve().parents[1] / "host_access_insert.py").read_text()
SECRET = "sensitive-request-token-and-response-body"

class HttpError(Exception):
    def __init__(self, code):
        super().__init__(SECRET)
        self.code = code
    @property
    def status_code(self):
        if isinstance(self.code, Exception):
            raise self.code
        return self.code
    def __str__(self):
        raise AssertionError("Exception contents must never be inspected")


def execute(kind="host-read-role", fail_at=None, error=None):
    modules = {}
    def module(name):
        if name not in modules:
            value = types.ModuleType(name)
            value.__path__ = []
            modules[name] = value
            if "." in name:
                parent, child = name.rsplit(".", 1)
                setattr(module(parent), child, value)
        return modules[name]
    def fail(phase):
        if phase == fail_at:
            raise error
    class Setting:
        def __getattr__(self, key): return self
        def Set(self, value): fail("configuration")
    module("googlecloudsdk.core.properties").VALUES = Setting()
    class Credentials:
        def __enter__(self): fail("credential-context")
        def __exit__(self, *args): fail("credential-context-exit")
    module("googlecloudsdk.core.credentials.creds_context_managers").CredentialProvidersManager = Credentials
    module("apitools.base.py.exceptions").HttpError = HttpError
    encoding = module("apitools.base.py.encoding")
    def decode(cls, text):
        fail("request-construction")
        return json.loads(text)
    def encode(value):
        fail("response-serialization")
        return json.dumps(value)
    encoding.JsonToMessage = decode
    encoding.MessageToJson = encode
    for name in ["googlecloudsdk.generated_clients.apis.iam.v1.iam_v1_messages",
                 "googlecloudsdk.generated_clients.apis.cloudresourcemanager.v1.cloudresourcemanager_v1_messages"]:
        module(name).__getattr__ = lambda name: lambda **kwargs: types.SimpleNamespace(**kwargs)
    calls = []
    client = types.SimpleNamespace(num_retries=9)
    def dispatch(request):
        calls.append(request)
        assert client.num_retries == 0
        fail("dispatch")
        return {"name": "projects/example-project/roles/example", "etag": "example-etag"}
    client.projects_roles = types.SimpleNamespace(Create=dispatch)
    client.projects = types.SimpleNamespace(SetIamPolicy=dispatch)
    def get_client(*args, **kwargs):
        fail("client-construction")
        assert kwargs == {"http_timeout_sec": 20, "skip_activation_prompt": True}
        return client
    module("googlecloudsdk.api_lib.util.apis").GetClientInstance = get_client
    target = {"account": "operator@example.invalid", "project": "example-project", "kind": kind,
              "body": {"roleId": "example", "role": {"description": SECRET}}}
    out, err = io.StringIO(), io.StringIO()
    status = 0
    with patch.dict(sys.modules, modules), patch.object(sys, "argv", ["sdk", "/synthetic-sdk", json.dumps(target)]), patch.object(sys, "path", list(sys.path)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            exec(compile(SOURCE, "host_access_insert.py", "exec"), {"__name__": "__main__"})
        except SystemExit as failure:
            status = failure.code
    return status, out.getvalue(), err.getvalue(), calls


class HostAccessFailureTests(unittest.TestCase):
    def check_failure(self, phase, error, category, code=0, kind="host-read-role"):
        status, out, err, calls = execute(kind, phase, error)
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out), {"schema": "HostAccessMutationFailureV1", "phase": phase,
                         "category": category, "httpStatus": code, "outcome": "unknown"})
        self.assertNotIn(SECRET, out + err)
        self.assertLess(len(out.encode()), 512)
        self.assertEqual(len(calls), int(phase in ("dispatch", "credential-context-exit", "response-serialization")))
        self.assertEqual(err, "host access mutation outcome unknown; preserve records and investigate\n")

    def test_success_remains_provider_response(self):
        for kind in ["host-read-role", "host-metrics-role", "host-read-binding", "host-metrics-binding"]:
            with self.subTest(kind=kind):
                status, out, err, calls = execute(kind)
                self.assertEqual((status, err, len(calls)), (0, "", 1))
                self.assertEqual(json.loads(out), {"name": "projects/example-project/roles/example", "etag": "example-etag"})

    def test_http_failures_never_retry_or_expose_contents(self):
        for kind in ["host-read-role", "host-metrics-role", "host-read-binding", "host-metrics-binding"]:
            for code in [400, 401, 403, 409, 429, 500, 503]:
                with self.subTest(kind=kind, code=code):
                    self.check_failure("dispatch", HttpError(code), "http", code, kind)

    def test_unusable_http_status_is_zero(self):
        for code in [True, "403", 99, 600, None, KeyError(SECRET)]:
            with self.subTest(code=type(code).__name__):
                self.check_failure("dispatch", HttpError(code), "http")

    def test_before_dispatch_failures_have_no_call(self):
        for phase in ["configuration", "request-construction", "credential-context", "client-construction"]:
            with self.subTest(phase=phase):
                self.check_failure(phase, RuntimeError(SECRET), "unknown")

    def test_late_failure_keeps_outcome_unknown(self):
        for phase in ["credential-context-exit", "response-serialization"]:
            with self.subTest(phase=phase):
                self.check_failure(phase, ValueError(SECRET), "invalid-data")

    def test_transport_categories_are_fixed(self):
        for error, category in [(TimeoutError(SECRET), "timeout"), (OSError(SECRET), "os-error"),
                                (ValueError(SECRET), "invalid-data"), (RuntimeError(SECRET), "unknown")]:
            with self.subTest(category=category):
                self.check_failure("dispatch", error, category)

    def test_unsupported_kind_is_not_dispatched(self):
        self.check_failure("request-construction", ValueError(SECRET), "invalid-data", kind="unsupported")


if __name__ == "__main__":
    unittest.main()
