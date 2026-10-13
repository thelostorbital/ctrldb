# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Long-lived read worker for one pinned Cloud SDK: runs gcloud commands
in-process, or one of CtrlDB's fixed embedded SDK programs, per request.

Each request line is JSON {"id", "cli": [argv]} or {"id", "program", "argv"};
each reply line is JSON {"id", "stdout", "stderr" (base64), "code"}. A
request is answered exactly as the separate process would have finished:
the same stdout bytes, stderr text and exit status. Interpreter state that a
request changes (sys.path, sys.argv, os.environ, which holds SDK properties
set during the request, and the gcloud output streams) is restored before
the next one. Any protocol error ends the worker."""
import base64
import io
import json
import os
import sys

ROOT = sys.argv[1]
LIB = [ROOT + "/lib/third_party", ROOT + "/lib"]
BASE_PATH = list(sys.path)
BASE_ARGV = list(sys.argv)
CLI = None


class Capture(io.TextIOWrapper):
    """A text stream with a binary buffer, like the process's stdout."""

    def __init__(self):
        self.raw_bytes = io.BytesIO()
        super().__init__(self.raw_bytes, encoding="utf-8", errors="strict", newline="", write_through=True)

    def value(self):
        self.flush()
        return self.raw_bytes.getvalue()


def exit_code(value):
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    return 1


def run(function):
    out, err = Capture(), Capture()
    saved = sys.stdout, sys.stderr
    # SDK properties set during a request live in os.environ; a separate
    # process would have discarded them.
    environment = dict(os.environ)
    sys.stdout, sys.stderr = out, err
    code = 0
    try:
        function(out, err)
    except SystemExit as stop:
        code = exit_code(stop.code)
    except BaseException:  # noqa: BLE001 - a process would also have failed
        code = 1
        err.write("ctrldb sdk worker: request failed\n")
    finally:
        sys.stdout, sys.stderr = saved
        sys.path[:] = BASE_PATH
        sys.argv[:] = BASE_ARGV
        os.environ.clear()
        os.environ.update(environment)
    return out.value(), err.value(), code


def cli(args):
    def execute(out, err):
        global CLI
        sys.path[:] = LIB + BASE_PATH
        from googlecloudsdk import gcloud_main
        from googlecloudsdk.core import log
        log.Reset(out, err)
        try:
            if CLI is None:
                CLI = gcloud_main.CreateCLI([])
            CLI.Execute(list(args))
        finally:
            log.Reset(io.StringIO(), io.StringIO())
    return run(execute)


def program(text, argv):
    def execute(out, err):
        sys.argv[:] = ["-c"] + list(argv)
        exec(compile(text, "<string>", "exec"), {"__name__": "__main__", "__builtins__": __builtins__})
    return run(execute)


def main():
    # Replies use a private copy of the pipe; descriptors 1 and 2 go to
    # /dev/null so no stray library write can reach the protocol stream.
    reply = os.fdopen(os.dup(1), "wb", buffering=0)
    null = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null, 1)
    os.dup2(null, 2)
    for line in sys.stdin.buffer:
        request = json.loads(line)
        if set(request) == {"id", "cli"} and isinstance(request["cli"], list) and all(isinstance(a, str) for a in request["cli"]):
            out, err, code = cli(request["cli"])
        elif set(request) == {"id", "program", "argv"} and isinstance(request["program"], str) and isinstance(request["argv"], list) and all(isinstance(a, str) for a in request["argv"]):
            out, err, code = program(request["program"], request["argv"])
        else:
            raise ValueError("unsupported request")
        reply.write(json.dumps({"id": request["id"], "stdout": base64.b64encode(out).decode(), "stderr": base64.b64encode(err).decode(), "code": code}).encode() + b"\n")


if __name__ == "__main__":
    main()
