# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

def _ctrldb_quota(project):
    import json, os
    request = (json.dumps(project) + "\n").encode("ascii")
    if len(request) > 256 or os.write(3, request) != len(request):
        raise RuntimeError("quota request failed")
    if os.read(4, 1) != b"G":
        raise RuntimeError("quota permit unavailable")
