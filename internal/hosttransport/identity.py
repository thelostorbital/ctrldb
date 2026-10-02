# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Read only the original guest identity needed for controller enrollment."""
import json
import signal
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("metadata redirect")


def metadata(name):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request("http://169.254.169.254/computeMetadata/v1/" + name,
                                     headers={"Metadata-Flavor": "Google"})
    with opener.open(request, timeout=3) as response:
        if response.status != 200 or response.headers.get("Metadata-Flavor") != "Google":
            raise ValueError("metadata response")
        data = response.read(1025)
        if len(data) > 1024:
            raise ValueError("metadata size")
        return data.decode("ascii")


def main():
    signal.alarm(20)
    values = {key: metadata(path) for key, path in [
        ("project", "project/project-id"), ("zone", "instance/zone"),
        ("instanceId", "instance/id"), ("instance", "instance/name"),
        ("privateAddress", "instance/network-interfaces/0/ip"),
        ("hostname", "instance/hostname")]}
    print(json.dumps({"schema": "HostGuestIdentityV1", **values}, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("guest identity unavailable") from None
