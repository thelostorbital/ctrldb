# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Create one approved XFS volume, or independently verify its original result.

The controller must retain original VM/disk creation custody. Guest device names
and UUIDs alone cannot establish that custody. Intent is create-only; no failure
path retries, repairs, unmounts, removes records, or reformats a volume.
"""
import datetime
import fcntl
import hashlib
import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import threading
import time
import urllib.request


def require(condition):
    if not condition:
        raise ValueError("volume precondition")


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value)
        value[key] = item
    return value


def validate(request):
    keys = ["schema", "operationId", "project", "zone", "instanceId", "diskId",
            "deviceName", "sizeBytes", "stack", "mountPoint", "filesystemUUID", "expiresAt"]
    require(list(request) == keys and request["schema"] == "HostVolumeRequestV1")
    patterns = {
        "operationId": r"op-[0-9a-f]{16}",
        "project": r"[a-z][a-z0-9-]{4,28}[a-z0-9]",
        "zone": r"[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]",
        "instanceId": r"[1-9][0-9]{0,19}", "diskId": r"[1-9][0-9]{0,19}",
        "deviceName": r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?",
        "stack": r"/opt/ctrldb(?:-[a-z0-9][a-z0-9-]{0,39})?",
        "mountPoint": r"/(?:srv|mnt|var/lib)/[a-z][a-z0-9-]{0,62}",
        "filesystemUUID": r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        "expiresAt": r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
    }
    for key, pattern in patterns.items():
        require(type(request[key]) is str and re.fullmatch(pattern, request[key]) is not None)
    require(all(int(request[key]) <= 2**64 - 1 for key in ["instanceId", "diskId"]))
    require(request["filesystemUUID"] != "00000000-0000-0000-0000-000000000000")
    require(type(request["sizeBytes"]) is int and 1 << 30 <= request["sizeBytes"] <= 65536 << 30)
    require(request["sizeBytes"] % (1 << 30) == 0)
    deadline = datetime.datetime.strptime(request["expiresAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    require(0 < deadline - time.time() <= 300)
    return deadline


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("metadata redirect")


def metadata(name):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request("http://169.254.169.254/computeMetadata/v1/" + name,
                                     headers={"Metadata-Flavor": "Google"})
    with opener.open(request, timeout=3) as response:
        require(response.status == 200 and response.headers.get("Metadata-Flavor") == "Google")
        data = response.read(1025)
        require(len(data) <= 1024)
        return data.decode("ascii")


def directory(path):
    """Walk every component without following user-controlled symlinks."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.strip("/").split("/"):
            require(part not in ["", ".", ".."])
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            require(info.st_uid == 0 and info.st_gid == 0 and stat.S_IMODE(info.st_mode) & 0o7022 == 0)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_file(parent, name, maximum, mode=None):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0)
        require(stat.S_IMODE(info.st_mode) & 0o022 == 0 and (mode is None or stat.S_IMODE(info.st_mode) == mode))
        data = os.read(fd, maximum + 1)
        require(len(data) <= maximum and os.read(fd, 1) == b"")
        return data
    finally:
        os.close(fd)


def create_file(parent, name, data, mode):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=parent)
    try:
        offset = 0
        while offset < len(data):
            count = os.write(fd, data[offset:])
            require(count > 0)
            offset += count
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(parent)


def absent(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ValueError("existing volume state")


def unit(request):
    mount = request["mountPoint"]
    # Supported paths contain only ASCII letters, digits, slash and hyphen.
    name = mount[1:].replace("-", "\\x2d").replace("/", "-") + ".mount"
    body = ("[Unit]\nDescription=CtrlDB approved data volume\n\n[Mount]\n"
            "What=/dev/disk/by-uuid/" + request["filesystemUUID"] + "\nWhere=" + mount +
            "\nType=xfs\nOptions=defaults,nodev,nosuid\n\n[Install]\nWantedBy=multi-user.target\n")
    return name, body.encode()


def mounts(data):
    require(0 < len(data) <= 1 << 20 and data.endswith("\n"))
    result, seen = [], set()
    for line in data.splitlines():
        fields = line.split(" ")
        require(len(fields) >= 10 and all(fields))
        split = fields.index("-", 6)
        require(len(fields) == split + 4 and re.fullmatch(r"[1-9][0-9]*", fields[0]) is not None)
        require(fields[0] not in seen and re.fullmatch(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)", fields[2]) is not None)
        seen.add(fields[0])
        result.append((fields[0], fields[2], fields[3], fields[4], fields[5], fields[split + 1], fields[split + 3]))
    return result


def volume_mount(rows, point, device, mounted):
    selected = []
    for row in rows:
        require(not row[3].startswith(point + "/"))
        if row[1] == device or row[3] == point:
            selected.append(row)
    if not mounted:
        require(not selected)
        return ""
    require(len(selected) == 1)
    row = selected[0]
    require(row[1:4] == (device, "/", point) and row[5] == "xfs")
    require({"nodev", "nosuid"}.issubset(row[4].split(",")))
    for value in [row[4], row[6]]:
        options = value.split(",")
        require("rw" in options and "ro" not in options and len(set(options)) == len(options))
    return row[0]


def command(args, deadline, descriptors=()):
    """Bound output and lifetime; cancellation also terminates the child group."""
    require(time.time() < deadline and args[0].startswith("/"))
    child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, pass_fds=descriptors,
                             start_new_session=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
    data = bytearray()
    try:
        while True:
            require(time.time() < deadline)
            ready, _, _ = select.select([child.stdout], [], [], min(1, deadline - time.time()))
            if not ready:
                continue
            chunk = os.read(child.stdout.fileno(), 65537 - len(data))
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= 65536)
        require(child.wait(timeout=max(0.001, deadline - time.time())) == 0)
        return bytes(data)
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
        child.wait(timeout=5)
        child.stdout.close()


def small(path, maximum=4096):
    with open(path, "rb") as source:
        data = source.read(maximum + 1)
    require(len(data) <= maximum)
    return data


def mount_rows():
    return mounts(small("/proc/self/mountinfo", 1 << 20).decode("ascii"))


def inspect_device(fd, request):
    info = os.fstat(fd)
    require(stat.S_ISBLK(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) & 0o002 == 0)
    alias = os.stat("/dev/disk/by-id/google-" + request["deviceName"])
    require((alias.st_dev, alias.st_ino, alias.st_rdev) == (info.st_dev, info.st_ino, info.st_rdev))
    device = str(os.major(info.st_rdev)) + ":" + str(os.minor(info.st_rdev))
    root = os.path.realpath("/sys/dev/block/" + device)
    require(root.startswith("/sys/devices/") and small(root + "/dev") == (device + "\n").encode())
    require(b"DEVTYPE=disk\n" in small(root + "/uevent") and not os.path.exists(root + "/partition"))
    require(not os.listdir(root + "/holders") and not os.listdir(root + "/slaves"))
    require(not any(os.path.exists(root + "/" + name + "/partition") for name in os.listdir(root)))
    require(int(small(root + "/size")) * 512 == request["sizeBytes"] and small(root + "/ro") == b"0\n")
    require(os.stat("/").st_dev != info.st_rdev)
    return device, root


def filesystem(fd, request):
    block = os.pread(fd, 512, 0)
    require(len(block) == 512 and block[:4] == b"XFSB")
    require(block[32:48].hex() == request["filesystemUUID"].replace("-", ""))


def no_fstab_conflict(fd, request):
    target = os.fstat(fd).st_rdev
    for line in small("/etc/fstab", 65536).decode("ascii").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split()
        require(4 <= len(fields) <= 6)
        source, point = [re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value) for value in fields[:2]]
        require(point != request["mountPoint"] and not point.startswith(request["mountPoint"] + "/"))
        require(source != "UUID=" + request["filesystemUUID"])
        if source.startswith("/") and os.path.exists(source):
            require(os.stat(source).st_rdev != target)


def effective_unit(unit_name, deadline):
    # systemd 249 exposes these as stable D-Bus properties; --all retains the
    # empty DropInPaths value. Never infer effective configuration from cat.
    expected = dict(LoadState="loaded", FragmentPath="/etc/systemd/system/" + unit_name,
                    DropInPaths="", UnitFileState="enabled", NeedDaemonReload="no", Transient="no")
    output = command(["/usr/bin/systemctl", "show", "--all", "--no-pager",
                      "--property=" + ",".join(expected), unit_name], deadline)
    require(len(output) <= 4096 and output.endswith(b"\n"))
    pairs = []
    for line in output.decode("ascii").splitlines():
        key, separator, value = line.partition("=")
        require(separator == "=")
        pairs.append((key, value))
    require(unique(pairs) == expected)


def verify_mount(fd, request, system, wants, unit_name, unit_body, deadline):
    device, _ = inspect_device(fd, request)
    filesystem(fd, request)
    require(os.stat("/dev/disk/by-uuid/" + request["filesystemUUID"]).st_rdev == os.fstat(fd).st_rdev)
    require(read_file(system, unit_name, 4096, 0o644) == unit_body)
    require(os.readlink(unit_name, dir_fd=wants) == "../" + unit_name)
    effective_unit(unit_name, deadline)
    no_fstab_conflict(fd, request)
    mount_id = volume_mount(mount_rows(), request["mountPoint"], device, True)
    mount_fd = directory(request["mountPoint"])
    try:
        require(os.fstat(mount_fd).st_dev == os.fstat(fd).st_rdev)
        require(stat.S_IMODE(os.fstat(mount_fd).st_mode) == 0o700)
        descriptor = small("/proc/self/fdinfo/" + str(mount_fd)).decode("ascii")
        require(re.findall(r"^mnt_id:\s*([0-9]+)$", descriptor, re.MULTILINE) == [mount_id])
        require(volume_mount(mount_rows(), request["mountPoint"], device, True) == mount_id)
    finally:
        os.close(mount_fd)
    return device, mount_id


def publish_filesystem(fd, request, sysfs, deadline):
    # udev needs LOCK_SH to probe the newly formatted filesystem. Keeping our
    # formatting LOCK_EX through trigger/settle suppresses that probe and leaves
    # the UUID link unavailable. Retain a shared lock while udev reads, then
    # reacquire exclusive custody and recheck identity/UUID before any mount.
    require(inspect_device(fd, request)[1] == sysfs)
    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    command(["/usr/bin/udevadm", "trigger", "--action=change", "--", sysfs], deadline)
    command(["/usr/bin/udevadm", "settle", "--timeout=10"], deadline)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    require(inspect_device(fd, request)[1] == sysfs)
    filesystem(fd, request)
    require(os.stat("/dev/disk/by-uuid/" + request["filesystemUUID"]).st_rdev == os.fstat(fd).st_rdev)


def prepare(request, deadline, root, system, wants, fd, unit_name, unit_body):
    operation = request["operationId"]
    intent_name, result_name = ".volume-" + operation + ".intent.json", ".volume-" + operation + ".result.json"
    for parent, name in [(root, intent_name), (root, result_name), (system, unit_name), (wants, unit_name)]:
        absent(parent, name)
    parent = directory(os.path.dirname(request["mountPoint"]))
    try:
        absent(parent, os.path.basename(request["mountPoint"]))
        device, sysfs = inspect_device(fd, request)
        volume_mount(mount_rows(), request["mountPoint"], device, False)
        no_fstab_conflict(fd, request)
        target = "/proc/self/fd/" + str(fd)
        signatures = command(["/usr/sbin/wipefs", "--no-act", "--json", target], deadline, (fd,))
        require(json.loads(signatures, object_pairs_hook=unique) == {"signatures": []})
        # The durable intent precedes every write to disk or host configuration.
        create_file(root, intent_name, encode(request), 0o600)
        inspect_device(fd, request)
        volume_mount(mount_rows(), request["mountPoint"], device, False)
        require(time.time() < deadline)
        # Deliberately no -f: existing signatures must never be overwritten.
        command(["/usr/sbin/mkfs.xfs", "-q", "-m", "crc=1,uuid=" + request["filesystemUUID"], target], deadline, (fd,))
        filesystem(fd, request)
        os.fsync(fd)
        publish_filesystem(fd, request, sysfs, deadline)
        inspect_device(fd, request)
        volume_mount(mount_rows(), request["mountPoint"], device, False)
        os.mkdir(os.path.basename(request["mountPoint"]), 0o700, dir_fd=parent)
        os.fsync(parent)
        command(["/usr/bin/mount", "-t", "xfs", "-o", "nodev,nosuid", target, request["mountPoint"]], deadline, (fd,))
        # The new filesystem root starts with mkfs defaults. Set its mode only
        # after matching the mounted block device; never chmod a fallback path.
        mount_id = volume_mount(mount_rows(), request["mountPoint"], device, True)
        mount_fd = directory(request["mountPoint"])
        try:
            require(os.fstat(mount_fd).st_dev == os.fstat(fd).st_rdev)
            os.fchmod(mount_fd, 0o700)
            os.fsync(mount_fd)
        finally:
            os.close(mount_fd)
        create_file(system, unit_name, unit_body, 0o644)
        os.symlink("../" + unit_name, unit_name, dir_fd=wants)
        os.fsync(wants)
        command(["/usr/bin/systemctl", "daemon-reload"], deadline)
        observed_device, observed_mount = verify_mount(fd, request, system, wants, unit_name, unit_body, deadline)
        require(observed_device == device and observed_mount == mount_id and time.time() < deadline)
        receipt = dict(schema="HostVolumePreparedV1", requestSHA256=digest(encode(request)),
                       unitSHA256=digest(unit_body), filesystemUUID=request["filesystemUUID"],
                       device=device, mountId=mount_id)
        create_file(root, result_name, encode(receipt), 0o600)
        require(time.time() < deadline)
        return receipt
    finally:
        os.close(parent)


def verify(request, root, system, wants, fd, unit_name, unit_body, expected, deadline):
    operation = request["operationId"]
    require(read_file(root, ".volume-" + operation + ".intent.json", 8192, 0o600) == encode(request))
    raw = read_file(root, ".volume-" + operation + ".result.json", 8192, 0o600)
    require(digest(raw) == expected)
    device, mount_id = verify_mount(fd, request, system, wants, unit_name, unit_body, deadline)
    receipt = dict(schema="HostVolumePreparedV1", requestSHA256=digest(encode(request)),
                   unitSHA256=digest(unit_body), filesystemUUID=request["filesystemUUID"],
                   device=device, mountId=mount_id)
    require(raw == encode(receipt))
    receipt["schema"] = "HostVolumeVerifiedV1"
    return receipt


def interrupted(_signal, _frame):
    raise InterruptedError("volume session ended")


def heartbeat():
    # A lost controller or SSH channel cannot leave an unbounded formatter.
    # Signals interrupt the main thread; command() kills its entire child group.
    while True:
        ready, _, _ = select.select([0], [], [], 5)
        if not ready or os.read(0, 1) != b".":
            os.kill(os.getpid(), signal.SIGTERM)
            return


def main(args):
    require(len(args) == 2 and args[0] in ["prepare", "verify"])
    require((args[0] == "prepare" and args[1] == "-") or (args[0] == "verify" and re.fullmatch(r"[0-9a-f]{64}", args[1]) is not None))
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() == 0)
    require(os.stat("/proc/self/ns/mnt").st_ino == os.stat("/proc/1/ns/mnt").st_ino)
    for number in [signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGALRM]:
        signal.signal(number, interrupted)
    signal.setitimer(signal.ITIMER_REAL, 10)
    data = bytearray()
    while len(data) <= 8192:
        char = os.read(0, 1)
        require(char != b"")
        if char == b"\n":
            break
        data.extend(char)
    require(len(data) <= 8192)
    request = json.loads(data, object_pairs_hook=unique)
    require(encode(request) == data)
    deadline = validate(request)
    signal.setitimer(signal.ITIMER_REAL, deadline - time.time())
    threading.Thread(target=heartbeat, daemon=True).start()
    require(metadata("project/project-id") == request["project"] and metadata("instance/id") == request["instanceId"])
    require(re.fullmatch(r"projects/[1-9][0-9]*/zones/" + re.escape(request["zone"]), metadata("instance/zone")) is not None)
    opened = []
    try:
        for path in [request["stack"], "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants"]:
            opened.append(directory(path))
        root, system, wants = opened
        require(stat.S_IMODE(os.fstat(root).st_mode) == 0o700)
        flags = os.O_RDWR if args[0] == "prepare" else os.O_RDONLY
        fd = os.open("/dev/disk/by-id/google-" + request["deviceName"], flags | os.O_NONBLOCK)
        opened.append(fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        unit_name, unit_body = unit(request)
        if args[0] == "prepare":
            result = prepare(request, deadline, root, system, wants, fd, unit_name, unit_body)
        else:
            result = verify(request, root, system, wants, fd, unit_name, unit_body, args[1], deadline)
        require(time.time() < deadline)
        os.write(1, encode(result) + b"\n")
    finally:
        for fd in reversed(opened):
            os.close(fd)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except BaseException:
        sys.stderr.write("volume preparation refused or incomplete; preserve intent and investigate\n")
        sys.exit(1)
