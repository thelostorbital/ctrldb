# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Run the actual embedded deletion program with synthetic SDK responses."""

import contextlib
import io
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch


class Properties:
    def __getattr__(self, name):
        return self

    def Set(self, value):
        pass


class ConditionalRoleDeleteTest(unittest.TestCase):
    def invoke(self, etag, failure=False):
        requests = []
        factories = []

        def dispatch(request):
            requests.append(request)
            if failure:
                raise RuntimeError("sensitive provider diagnostic")
            return {"name": request.name, "etag": "bmV4dA==", "deleted": True}

        client = types.SimpleNamespace(projects_roles=types.SimpleNamespace(Delete=dispatch), num_retries=99)

        def factory(*args, **kwargs):
            factories.append((args, kwargs))
            return client

        modules = {}

        def module(name, **attributes):
            pieces = name.split(".")
            for length in range(1, len(pieces) + 1):
                key = ".".join(pieces[:length])
                if key not in modules:
                    modules[key] = types.ModuleType(key)
                    modules[key].__path__ = []
                if length > 1:
                    setattr(modules[".".join(pieces[:length - 1])], pieces[length - 1], modules[key])
            for key, value in attributes.items():
                setattr(modules[name], key, value)

        module("googlecloudsdk.core.properties", VALUES=Properties())
        module("googlecloudsdk.core.credentials.creds_context_managers", CredentialProvidersManager=contextlib.nullcontext)
        module("googlecloudsdk.api_lib.util.apis", GetClientInstance=factory)
        module("googlecloudsdk.generated_clients.apis.iam.v1.iam_v1_messages", IamProjectsRolesDeleteRequest=types.SimpleNamespace)
        module("apitools.base.py.encoding", MessageToJson=json.dumps)
        source = Path(__file__).with_name("iam_sdk_delete.py")
        target = dict(account="operator@example.invalid", project="example-project", roleId="ctrldbExample", etag=etag)
        stdout, stderr = io.StringIO(), io.StringIO()
        code = 0
        with patch.dict(sys.modules, modules), patch.object(sys, "argv", [str(source), "/sdk", json.dumps(target)]), \
                patch.object(sys, "path", list(sys.path)), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                exec(compile(source.read_text(), str(source), "exec"), {"__name__": "__main__"})
            except SystemExit as error:
                code = error.code
        self.assertEqual(client.num_retries, 0)
        self.assertEqual(factories, [(("iam", "v1"), dict(http_timeout_sec=30, skip_activation_prompt=True))])
        self.assertNotIn("sensitive provider diagnostic", stdout.getvalue() + stderr.getvalue())
        return code, stdout.getvalue(), stderr.getvalue(), requests

    def test_exact_project_role_and_binary_etag_reach_single_delete(self):
        code, output, error, requests = self.invoke("ZXhhbXBsZQ==")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(len(requests), 1)
        self.assertEqual(vars(requests[0]), dict(name="projects/example-project/roles/ctrldbExample", etag=b"example"))
        self.assertTrue(json.loads(output)["deleted"])

    def test_invalid_or_empty_etag_never_dispatches(self):
        for etag in ("", "not-base64", "ZXhh bXBsZQ==", "ZXhhbXBsZQ"):
            with self.subTest(etag=etag):
                code, output, error, requests = self.invoke(etag)
                self.assertEqual((code, output, requests), (1, "", []))
                self.assertIn("investigate before retrying", error)

    def test_conflict_or_lost_response_never_retries_or_claims_success(self):
        code, output, error, requests = self.invoke("ZXhhbXBsZQ==", failure=True)
        self.assertEqual((code, output, len(requests)), (1, "", 1))
        self.assertIn("investigate before retrying", error)


if __name__ == "__main__":
    unittest.main()
