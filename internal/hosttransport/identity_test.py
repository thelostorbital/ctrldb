# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
import contextlib
import importlib.util
import io
import json
import pathlib
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("guest_identity", pathlib.Path(__file__).with_name("identity.py"))
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)


class Response:
    status = 200
    headers = {"Metadata-Flavor": "Google"}
    data = b"example-db"

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, size):
        if size != 1025:
            raise AssertionError("unbounded metadata read")
        return self.data


class IdentityTests(unittest.TestCase):
    def test_metadata_request_is_fixed_and_bounded(self):
        class Opener:
            def open(self, request, timeout):
                self_test.assertEqual(request.full_url, "http://169.254.169.254/computeMetadata/v1/instance/name")
                self_test.assertEqual(request.get_header("Metadata-flavor"), "Google")
                self_test.assertEqual(timeout, 3)
                return Response()
        self_test = self
        with patch.object(identity.urllib.request, "build_opener", return_value=Opener()) as build:
            self.assertEqual(identity.metadata("instance/name"), "example-db")
            self.assertEqual(build.call_args.args[0].proxies, {})
            self.assertIsInstance(build.call_args.args[1], identity.NoRedirect)

    def test_invalid_metadata_is_rejected(self):
        for field, value in [("status", 500), ("headers", {}), ("data", b"x" * 1025), ("data", b"\xff")]:
            with self.subTest(field=field), patch.object(Response, field, value), patch.object(identity.urllib.request.OpenerDirector, "open", return_value=Response()):
                with self.assertRaises((ValueError, UnicodeError)):
                    identity.metadata("instance/name")
        with self.assertRaises(ValueError):
            identity.NoRedirect().redirect_request(None, None, 302, "redirect", {}, "http://example.invalid")

    def test_query_scope_and_deadline(self):
        names = ["project/project-id", "instance/zone", "instance/id", "instance/name", "instance/network-interfaces/0/ip", "instance/hostname"]
        output = io.StringIO()
        with patch.object(identity, "metadata", side_effect=lambda name: name) as read, patch.object(identity.signal, "alarm") as alarm, contextlib.redirect_stdout(output):
            identity.main()
        self.assertEqual([call.args[0] for call in read.call_args_list], names)
        alarm.assert_called_once_with(20)
        self.assertEqual(json.loads(output.getvalue())["hostname"], "instance/hostname")


if __name__ == "__main__":
    unittest.main()
