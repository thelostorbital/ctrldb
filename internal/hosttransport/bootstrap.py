# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Fixed remote receiver. Run only through pinned SSH as root with Python -I.

The executable is held in a sealed anonymous Linux file. No upload pathname or
persistent staging file is created. The reviewed bootstrap writes its own
create-only installation intent before changing /opt.
"""
import datetime
import fcntl
import hashlib
import os
import re
import signal
import struct
import sys
import time
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("metadata redirect")


def read_exact(fd, size):
    chunks = []
    while size:
        chunk = os.read(fd, min(size, 65536))
        if not chunk:
            raise ValueError("short payload")
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def metadata(path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request("http://169.254.169.254/computeMetadata/v1/" + path,
                                     headers={"Metadata-Flavor": "Google"})
    with opener.open(request, timeout=3) as response:
        if response.status != 200 or response.headers.get("Metadata-Flavor") != "Google":
            raise ValueError("metadata response")
        data = response.read(1025)
        if len(data) > 1024:
            raise ValueError("metadata bound")
        return data.decode("ascii")


def main(args):
    if len(args) != 8 or sys.platform != "linux" or os.uname().machine != "x86_64" or os.geteuid() != 0:
        raise ValueError("receiver platform")
    program_hash, bundle_hash, stack, operation, expiry, project, zone, instance = args
    patterns = [r"[0-9a-f]{64}", r"[0-9a-f]{64}", r"ctrldb(?:-[a-z0-9][a-z0-9-]{0,39})?",
                r"op-[0-9a-f]{16}", r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
                r"[a-z][a-z0-9-]{4,28}[a-z0-9]", r"[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]", r"[1-9][0-9]{0,19}"]
    if any(re.fullmatch(pattern, value) is None for pattern, value in zip(patterns, args)) or len(stack) > 63 or int(instance) > 2**64 - 1:
        raise ValueError("receiver inputs")
    deadline = datetime.datetime.strptime(expiry, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    remaining = deadline - time.time()
    if not 0 < remaining <= 1800:
        raise ValueError("receiver expiry")
    # The real-time timer survives exec; a stalled transfer or installer cannot
    # outlive the reviewed expiry. Failure is ambiguous, never a retry signal.
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, remaining)
    if metadata("project/project-id") != project or metadata("instance/id") != instance:
        raise ValueError("receiver identity")
    if re.fullmatch(r"projects/[1-9][0-9]*/zones/" + re.escape(zone), metadata("instance/zone")) is None:
        raise ValueError("receiver zone")
    size = struct.unpack(">Q", read_exact(0, 8))[0]
    if not 64 <= size <= 128 * 1024 * 1024:
        raise ValueError("receiver size")
    # os.read does not prefetch archive bytes. They must remain on stdin for
    # ctrldb-bootstrap's bounded, signature-verified archive reader after exec.
    payload = read_exact(0, size)
    if payload[:6] != b"\x7fELF\x02\x01" or hashlib.sha256(payload).hexdigest() != program_hash:
        raise ValueError("receiver digest")
    fd = os.memfd_create("ctrldb-bootstrap", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        offset = 0
        while offset < len(payload):
            written = os.write(fd, memoryview(payload)[offset:])
            if written <= 0:
                raise ValueError("receiver write")
            offset += written
        os.fchmod(fd, 0o500)
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        if fcntl.fcntl(fd, fcntl.F_GET_SEALS) != seals or time.time() >= deadline:
            raise ValueError("receiver seal or expiry")
        os.lseek(fd, 0, os.SEEK_SET)
        os.execve(fd, ["ctrldb-bootstrap", "install", "--approved-digest", bundle_hash,
                      "--stack-name", stack, "--operation-id", operation, "--expires-at", expiry],
                  {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception:
        sys.stderr.write("bootstrap receiver refused or incomplete; preserve operation state\n")
        sys.exit(1)
