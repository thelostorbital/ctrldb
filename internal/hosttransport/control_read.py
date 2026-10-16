# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

"""Read the exact control object as this VM before any deployment host command.

No files, cloud resources, credentials, or policies are written. Success is
silent; the SSH shell executes its fixed command only after exit status zero.
"""

import base64
import datetime
import json
import re
import sys
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("constant")))


def number(value):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value) and int(value) < 2**64


def timestamp(value):
    match = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z", value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("timestamp")
    # Go's RFC3339Nano trims trailing zeros; Python 3.10's fromisoformat
    # accepts only three or six fractional digits. Keep nanoseconds separately
    # so compatibility never makes distinct bucket creation times compare equal.
    seconds = datetime.datetime.strptime(match[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    return seconds, int((match[2] or "").ljust(9, "0"))


def check(target):
    if set(target) != {"control", "instanceId", "instance", "zone", "serviceAccount"}:
        raise ValueError("target")
    control = target["control"]
    if set(control) != {"project", "projectNumber", "environment", "bucket", "bucketGeneration", "bucketCreatedAt"}:
        raise ValueError("control")
    if not all(number(value) for value in (target["instanceId"], control["projectNumber"], control["bucketGeneration"])):
        raise ValueError("identity")
    original_created = timestamp(control["bucketCreatedAt"])
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def get(url, headers, limit, metadata=False):
        request = urllib.request.Request(url, headers=headers, method="GET")
        with opener.open(request, timeout=10) as response:
            if response.status != 200 or (metadata and response.headers.get("Metadata-Flavor") != "Google"):
                raise ValueError("response")
            raw = response.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("size")
            return raw

    def metadata(path, limit=1024):
        return get("http://169.254.169.254/computeMetadata/v1/" + path,
                   {"Metadata-Flavor": "Google"}, limit, True).decode("ascii")

    expected = {"instance/id": target["instanceId"], "instance/name": target["instance"],
                "project/project-id": control["project"], "project/numeric-project-id": control["projectNumber"],
                "instance/service-accounts/default/email": target["serviceAccount"]}
    for path, value in expected.items():
        if metadata(path) != value:
            raise ValueError("VM identity")
    if metadata("instance/zone") != "projects/" + control["projectNumber"] + "/zones/" + target["zone"]:
        raise ValueError("VM zone")
    token = decode(metadata("instance/service-accounts/default/token", 16384))
    if (set(token) != {"access_token", "expires_in", "token_type"} or token["token_type"] != "Bearer"
            or not isinstance(token["access_token"], str) or not token["access_token"]
            or not isinstance(token["expires_in"], int) or isinstance(token["expires_in"], bool)
            or not 0 < token["expires_in"] <= 3600):
        raise ValueError("credential")
    headers = {"Authorization": "Bearer " + token["access_token"]}
    bucket_path = "https://storage.googleapis.com/storage/v1/b/" + urllib.parse.quote(control["bucket"], safe="")

    def bucket():
        value = decode(get(bucket_path + "?fields=name,projectNumber,generation,timeCreated", headers, 4096))
        if (set(value) != {"name", "projectNumber", "generation", "timeCreated"}
                or value["name"] != control["bucket"] or str(value["projectNumber"]) != control["projectNumber"]
                or str(value["generation"]) != control["bucketGeneration"]
                or timestamp(value["timeCreated"]) != original_created):
            raise ValueError("bucket identity")

    bucket()
    name = "locks/" + control["environment"] + ".json"
    value = decode(get(bucket_path + "/o/" + urllib.parse.quote(name, safe="") +
                       "?fields=bucket,name,generation,size", headers, 4096))
    if (set(value) != {"bucket", "name", "generation", "size"} or value["bucket"] != control["bucket"]
            or value["name"] != name or not number(value["generation"])
            or not number(value["size"]) or int(value["size"]) > 16384):
        raise ValueError("object identity")
    bucket()


def main():
    try:
        if len(sys.argv) != 2 or len(sys.argv[1]) > 4096:
            raise ValueError("arguments")
        check(decode(base64.b64decode(sys.argv[1], validate=True)))
    except Exception:
        sys.stderr.write("host control-object read refused; host command was not started\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
