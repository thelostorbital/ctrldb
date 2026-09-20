# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
# Fixed read-only observation. Controller validates canonical receipt scope/time.
import base64
import hashlib
import json
import os
import re
import stat
import sys

stack, key_hash, input_hash, result_hash = sys.argv[1:]
assert re.fullmatch(r"ctrldb(?:-[a-z0-9]+)*", stack)
assert all(re.fullmatch(r"[0-9a-f]{64}", v) for v in (key_hash, input_hash, result_hash))
assert os.geteuid() == 0
fds = []

def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
            s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def directory(name, parent=None, mode=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    fds.append(fd)
    s = os.fstat(fd)
    assert stat.S_ISDIR(s.st_mode) and s.st_uid == s.st_gid == 0
    assert not stat.S_IMODE(s.st_mode) & 0o022
    assert mode is None or stat.S_IMODE(s.st_mode) == mode
    return fd

def read_file(parent, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
        assert before.st_uid == before.st_gid == 0 and before.st_nlink == 1
        assert 0 < before.st_size <= limit
        chunks, remaining = [], limit + 1
        while remaining:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        assert len(data) == before.st_size and len(data) <= limit
        assert identity(before) == identity(os.fstat(fd))
        assert identity(before) == identity(os.stat(name, dir_fd=parent, follow_symlinks=False))
        return data, identity(before)
    finally:
        os.close(fd)

try:
    opt = directory("/opt")
    root = directory(stack, opt, 0o700)
    root_identity = identity(os.fstat(root))
    names = [("controller-session.pub", 32), ("operation-input.json", 2 << 20),
             ("controller-enrollment.intent.json", 4096), ("controller-enrollment.result.json", 4096)]
    observed = [read_file(root, name, limit) for name, limit in names]
    key, runner, intent, result = [value[0] for value in observed]
    assert len(key) == 32
    assert [hashlib.sha256(v).hexdigest() for v in (key, runner, result)] == [key_hash, input_hash, result_hash]
    # Detect replacement or modification during observation, including a stack
    # directory swapped while its old descriptor remains open. This is not a
    # promise that files cannot change after the observation completes.
    assert observed == [read_file(root, name, limit) for name, limit in names]
    assert root_identity == identity(os.fstat(root))
    assert root_identity == identity(os.stat(stack, dir_fd=opt, follow_symlinks=False))
    print(json.dumps(dict(Schema="HostEnrollmentVerificationV1", SessionKeySHA256=key_hash,
                          InputSHA256=input_hash, Intent=base64.b64encode(intent).decode(),
                          Result=base64.b64encode(result).decode()), separators=(",", ":")))
finally:
    for fd in reversed(fds):
        os.close(fd)
