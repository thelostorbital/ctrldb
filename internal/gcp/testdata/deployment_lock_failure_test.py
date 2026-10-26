# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Exercise the production diagnostic and main failure path without cloud I/O."""
import contextlib
import io
import json
import socket
import ssl
import sys
import types

namespace = {"__name__": "diagnostic_test"}
exec(compile(sys.argv[1], "deployment_lock_insert.py", "exec"), namespace)
secret = "SYNTHETIC_PRIVATE_TOKEN"


class CommunicationError(Exception):
    pass


class HttpError(CommunicationError):
    def __init__(self, status):
        super().__init__(secret)
        self.status_code = status


class GoogleAuthError(Exception):
    pass


sys.modules["apitools.base.py.exceptions"] = types.SimpleNamespace(
    HttpError=HttpError, CommunicationError=CommunicationError)
sys.modules["google.auth.exceptions"] = types.SimpleNamespace(GoogleAuthError=GoogleAuthError)
cases = [(TimeoutError(secret), "timeout", 0),
         (ssl.SSLError(secret), "tls", 0),
         (socket.gaierror(secret), "dns", 0),
         (ConnectionResetError(secret), "connection", 0),
         (GoogleAuthError(secret), "credentials", 0),
         (CommunicationError(secret), "sdk-communication", 0),
         (ImportError(secret), "sdk-import", 0),
         (OSError(secret), "os", 0),
         (ValueError(secret), "invalid-data", 0),
         (TypeError(secret), "invalid-data", 0),
         (KeyError(secret), "invalid-data", 0),
         (RuntimeError(secret), "unknown", 0)]
for status in (401, 403, 412, 429, 500, 503, 599):
    cases.append((HttpError(status), "http", status))
for status in (True, "503", secret, 99, 600, None):
    cases.append((HttpError(status), "http", 0))


class HostileStatus(HttpError):
    @property
    def status_code(self):
        raise RuntimeError(secret)

    def __init__(self):
        Exception.__init__(self, secret)


class HostileString(Exception):
    def __str__(self):
        raise AssertionError("must not stringify exception")


cases.extend([(HostileStatus(), "http", 0), (HostileString(), "unknown", 0)])
for error, category, status in cases:
    calls = []

    def fail(*args):
        calls.append(1)
        raise error

    namespace["insert"] = fail
    sys.argv = ["test", "unused-sdk", "{}"]
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            namespace["main"]()
        except SystemExit as result:
            assert result.code == 1
        else:
            raise AssertionError("failure returned success")
    assert calls == [1], "mutation retried"
    assert json.loads(out.getvalue()) == {
        "schema": "DeploymentObjectWriteFailureV1", "category": category,
        "httpStatus": status, "outcome": "unknown"}
    assert len(out.getvalue()) < 200
    assert secret not in out.getvalue() + err.getvalue()
    assert err.getvalue() == "object write outcome unknown; investigate before retrying\n"

# Missing SDK modules must not prevent the fallback diagnostic.
del sys.modules["apitools.base.py.exceptions"]
del sys.modules["google.auth.exceptions"]
assert namespace["failure_diagnostic"](RuntimeError(secret))["category"] == "unknown"
print("lock failure diagnostics passed")
