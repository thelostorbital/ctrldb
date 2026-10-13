# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Long-lived read worker for one pinned Cloud SDK: runs gcloud commands
in-process, or one of CtrlDB's fixed embedded SDK programs, per request.

Each request line is JSON {"id", "cli": [argv]} or {"id", "program", "argv"};
each reply line is JSON {"id", "stdout", "stderr" (base64), "code"}. A
request is answered exactly as the separate process would have finished:
the same stdout bytes, stderr text and exit status. Descriptors 1 and 2 are
private files during a request, so even output written directly to them is
captured; between requests they are /dev/null and replies use a private
copy of the pipe. Interpreter state that a
request changes (sys.path, sys.argv, os.environ, which holds SDK properties
set during the request, and the gcloud output streams) is restored before
the next one. Any protocol error ends the worker."""
import base64
import io
import json
import os
import sys
import tempfile

ROOT = sys.argv[1]
LIB = [ROOT + "/lib/third_party", ROOT + "/lib"]
BASE_PATH = list(sys.path)
BASE_ARGV = list(sys.argv)
CLI = None


NULL = None


def stream(fd):
    """A text stream writing straight through to descriptor fd."""
    return io.TextIOWrapper(io.BufferedWriter(io.FileIO(fd, "w", closefd=False)), encoding="utf-8", errors="strict", newline="", write_through=True)


def exit_code(value):
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    return 1


def run(function):
    # Descriptors 1 and 2 point at private files for the request, as a
    # process's would at its pipes: output written to sys.stdout, its binary
    # buffer, the descriptor itself or by a child process lands in order.
    out_file, err_file = tempfile.TemporaryFile(), tempfile.TemporaryFile()
    saved = sys.stdout, sys.stderr
    # SDK properties set during a request live in os.environ; a separate
    # process would have discarded them.
    environment = dict(os.environ)
    os.dup2(out_file.fileno(), 1)
    os.dup2(err_file.fileno(), 2)
    out, err = stream(1), stream(2)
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
        for s in (out, err):
            try:
                s.flush()
            except Exception:  # noqa: BLE001
                code = code or 1
        sys.stdout, sys.stderr = saved
        os.dup2(NULL, 1)
        os.dup2(NULL, 2)
        sys.path[:] = BASE_PATH
        sys.argv[:] = BASE_ARGV
        os.environ.clear()
        os.environ.update(environment)
    out_file.seek(0)
    err_file.seek(0)
    return out_file.read(), err_file.read(), code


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
    global NULL
    reply = os.fdopen(os.dup(1), "wb", buffering=0)
    NULL = os.open(os.devnull, os.O_WRONLY)
    os.dup2(NULL, 1)
    os.dup2(NULL, 2)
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
