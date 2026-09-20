# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Exercise the embedded reader; synthetic SDK responses never contact GCP."""

import contextlib
import io
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch


class HttpError(Exception):
    def __init__(self, status):
        super().__init__("sensitive provider diagnostic")
        self.status_code = status


class Properties:
    def __getattr__(self, name):
        return self

    def Set(self, value):
        pass


class RecordReaderTest(unittest.TestCase):
    def invoke(self, mode, responses):
        requests = []
        sequence = iter(responses)

        def dispatch(request):
            requests.append(request)
            response = next(sequence)
            if isinstance(response, Exception):
                raise response
            return response

        client = types.SimpleNamespace(
            objects=types.SimpleNamespace(Get=dispatch, List=dispatch), num_retries=99
        )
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
        module("googlecloudsdk.core.credentials.creds_context_managers",
               CredentialProvidersManager=contextlib.nullcontext)
        module("googlecloudsdk.api_lib.util.apis", GetClientInstance=lambda *a, **k: client)
        module("googlecloudsdk.generated_clients.apis.storage.v1.storage_v1_messages",
               StorageObjectsGetRequest=types.SimpleNamespace,
               StorageObjectsListRequest=types.SimpleNamespace)
        module("apitools.base.py.exceptions", HttpError=HttpError)
        module("apitools.base.py.encoding", MessageToJson=lambda item: json.dumps(vars(item)))
        target = dict(account="operator@example.invalid", project="example-project",
                      bucket="example-bucket", mode=mode, prefix="operations/example/",
                      object="operations/example/record.json")
        stdout, stderr = io.StringIO(), io.StringIO()
        source = Path(__file__).with_name("storage_sdk_records.py")
        code = 0
        with patch.dict(sys.modules, modules), patch.object(sys, "argv", [str(source), "/sdk", json.dumps(target)]), \
                patch.object(sys, "path", list(sys.path)), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                exec(compile(source.read_text(), str(source), "exec"), {"__name__": "__main__"})
            except SystemExit as error:
                code = error.code
        self.assertEqual(client.num_retries, 0)
        self.assertNotIn("sensitive provider diagnostic", stderr.getvalue())
        return code, stdout.getvalue(), stderr.getvalue(), requests

    def test_empty_intermediate_page_preserves_current_prefix_query(self):
        responses = [types.SimpleNamespace(items=[], nextPageToken="next"),
                     types.SimpleNamespace(items=[types.SimpleNamespace(name="operations/example/record.json")], nextPageToken=None)]
        code, output, error, requests = self.invoke("list", responses)
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(output), [{"name": "operations/example/record.json"}])
        self.assertEqual([r.pageToken for r in requests], [None, "next"])
        for request in requests:
            self.assertEqual((request.bucket, request.prefix, request.versions, request.maxResults),
                             ("example-bucket", "operations/example/", False, 1000))

    def test_repeated_token_or_foreign_name_never_returns_complete_listing(self):
        for responses in [
            [types.SimpleNamespace(items=[], nextPageToken="again")] * 2,
            [types.SimpleNamespace(items=[types.SimpleNamespace(name="other/record.json")], nextPageToken=None)],
            [types.SimpleNamespace(items=[], nextPageToken="next"), HttpError(403)],
        ]:
            with self.subTest(responses=responses):
                code, output, error, _ = self.invoke("list", responses)
                self.assertEqual(code, 1)
                self.assertTrue(error)
                with self.assertRaises(json.JSONDecodeError):
                    json.loads(output)

    def test_only_object_404_is_reported_absent(self):
        for status in [404, 403, 500]:
            with self.subTest(status=status):
                code, output, error, requests = self.invoke("get", [HttpError(status)])
                self.assertEqual(len(requests), 1)
                self.assertEqual((requests[0].bucket, requests[0].object),
                                 ("example-bucket", "operations/example/record.json"))
                if status == 404:
                    self.assertEqual((code, json.loads(output), error), (0, [], ""))
                else:
                    self.assertEqual((code, output), (1, ""))
                    self.assertTrue(error)


if __name__ == "__main__":
    unittest.main()
