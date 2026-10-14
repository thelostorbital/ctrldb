# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""One-shot growth of the original mounted XFS filesystem.

The embedding transport supplies `volume` from the reviewed volume.py bytes.
Cloud custody, recovery, cost approval and continuous ownership remain controller
requirements. No formatter, mount command, rescan, repair or retry exists here.
"""
import datetime
import fcntl
import json
import os
import re
import signal
import stat
import struct
import sys
import threading
import time

import ctrldb_volume as volume


def validate(request):
    volume.require(list(request) == ["schema", "operationId", "originalRequest", "originalReceipt",
                                    "oldSizeBytes", "newSizeBytes", "expiresAt"])
    volume.require(request["schema"] == "HostVolumeGrowthRequestV1")
    original = request["originalRequest"]
    current = dict(original)
    current["expiresAt"] = request["expiresAt"]
    deadline = volume.validate(current)
    previous_deadline = datetime.datetime.strptime(original["expiresAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    volume.require(previous_deadline.strftime("%Y-%m-%dT%H:%M:%SZ") == original["expiresAt"])
    volume.require(previous_deadline.timestamp() < time.time())
    operation = request["operationId"]
    volume.require(type(operation) is str and re.fullmatch(r"op-[0-9a-f]{16}", operation) is not None)
    volume.require(operation != original["operationId"])
    old, new = request["oldSizeBytes"], request["newSizeBytes"]
    volume.require(type(old) is int and type(new) is int)
    volume.require(original["sizeBytes"] <= old < new <= 65536 << 30)
    volume.require(old % (1 << 30) == 0 and new % (1 << 30) == 0)
    receipt = request["originalReceipt"]
    volume.require(list(receipt) == ["schema", "requestSHA256", "unitSHA256", "filesystemUUID", "device", "mountId"])
    volume.require(receipt["schema"] == "HostVolumePreparedV1")
    volume.require(receipt["requestSHA256"] == volume.digest(volume.encode(original)))
    volume.require(receipt["unitSHA256"] == volume.digest(volume.unit(original)[1]))
    volume.require(receipt["filesystemUUID"] == original["filesystemUUID"])
    volume.require(type(receipt["device"]) is str and re.fullmatch(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)", receipt["device"]) is not None)
    volume.require(type(receipt["mountId"]) is str and re.fullmatch(r"[1-9][0-9]*", receipt["mountId"]) is not None)
    current["sizeBytes"] = new
    return current, deadline


def geometry(fd, expected_uuid):
    # Linux x86_64 ABI, fs/xfs/libxfs/xfs_fs.h (Linux v5.15):
    # https://github.com/torvalds/linux/blob/v5.15/fs/xfs/libxfs/xfs_fs.h
    # XFS_IOC_FSGEOMETRY = _IOR('X',126,256), grow data = _IOW('X',110,16).
    # The full geometry ABI exposes health and reserved fields. No old-ABI fallback.
    raw = bytearray(256)
    volume.require(fcntl.ioctl(fd, 0x8100587E, raw, True) == 0)
    block, _, agblocks, agcount, logblocks, sector, inode, imaxpct = struct.unpack_from("<8I", raw)
    blocks, rtblocks, rtextents, logstart = struct.unpack_from("<4Q", raw, 32)
    version = struct.unpack_from("<i", raw, 88)[0]
    sick = struct.unpack_from("<I", raw, 112)[0]
    volume.require(raw[64:80].hex() == expected_uuid.replace("-", ""))
    volume.require(block == 4096 and sector in [512, 4096] and inode in [256, 512, 1024, 2048])
    volume.require(version == 5 and sick == 0 and raw[120:] == bytes(136))
    volume.require(0 < blocks <= (65536 << 30) // block and agblocks > 0 and agcount >= 2)
    volume.require((agcount - 1) * agblocks < blocks <= agcount * agblocks)
    volume.require(rtblocks == 0 and rtextents == 0 and 0 < logstart < blocks and 0 < logblocks < blocks)
    volume.require(0 <= imaxpct <= 100)
    return dict(blockSize=block, dataBlocks=blocks, allocationGroupBlocks=agblocks, inodePercent=imaxpct)


def mounted(fd, mount_fd, current, system, wants, deadline):
    device, mount_id = volume.verify_mount(fd, current, system, wants, *volume.unit(current), deadline)
    info = os.fstat(mount_fd)
    volume.require(info.st_dev == os.fstat(fd).st_rdev and stat.S_IMODE(info.st_mode) == 0o700)
    descriptor = volume.small("/proc/self/fdinfo/" + str(mount_fd)).decode("ascii")
    volume.require(re.findall(r"^mnt_id:\s*([0-9]+)$", descriptor, re.MULTILINE) == [mount_id])
    return device, mount_id


def original_records(root, request):
    original = request["originalRequest"]
    prefix = ".volume-" + original["operationId"]
    volume.require(volume.read_file(root, prefix + ".intent.json", 8192, 0o600) == volume.encode(original))
    volume.require(volume.read_file(root, prefix + ".result.json", 8192, 0o600) == volume.encode(request["originalReceipt"]))


def growth_receipt(request, current, identity, observed, schema):
    return dict(schema=schema, requestSHA256=volume.digest(volume.encode(request)),
                filesystemUUID=current["filesystemUUID"], device=identity[0], mountId=identity[1],
                oldSizeBytes=request["oldSizeBytes"], newSizeBytes=request["newSizeBytes"],
                blockSize=observed["blockSize"], dataBlocks=observed["dataBlocks"])


def inspect(request, current, deadline, root, system, wants, fd, mount_fd):
    # Before cloud resize, both the block device and XFS must have the approved
    # old size. Keep the historical request untouched for custody comparisons.
    current = dict(current, sizeBytes=request["oldSizeBytes"])
    prefix = ".volume-growth-" + request["operationId"]
    for suffix in [".intent.json", ".result.json"]:
        volume.absent(root, prefix + suffix)
    original_records(root, request)
    identity = mounted(fd, mount_fd, current, system, wants, deadline)
    before = geometry(mount_fd, current["filesystemUUID"])
    volume.require(before["dataBlocks"] * before["blockSize"] == request["oldSizeBytes"])
    tail = (request["newSizeBytes"] // before["blockSize"]) % before["allocationGroupBlocks"]
    volume.require(tail == 0 or tail >= 64)
    original_records(root, request)
    volume.require(mounted(fd, mount_fd, current, system, wants, deadline) == identity)
    volume.require(geometry(mount_fd, current["filesystemUUID"]) == before)
    for suffix in [".intent.json", ".result.json"]:
        volume.absent(root, prefix + suffix)
    volume.require(time.time() < deadline)
    return growth_receipt(request, current, identity, before, "HostVolumeGrowthInspectedV1")


def grow(request, current, deadline, root, system, wants, fd, mount_fd):
    prefix = ".volume-growth-" + request["operationId"]
    for suffix in [".intent.json", ".result.json"]:
        volume.absent(root, prefix + suffix)
    original_records(root, request)
    identity = mounted(fd, mount_fd, current, system, wants, deadline)
    before = geometry(mount_fd, current["filesystemUUID"])
    volume.require(before["dataBlocks"] * before["blockSize"] == request["oldSizeBytes"])
    target = request["newSizeBytes"] // before["blockSize"]
    # xfs_growfs_data_private rounds down a tail below XFS_MIN_AG_BLOCKS
    # (64 in Linux v5.15 xfs_fs.h). Refuse that case before intent rather than
    # silently leave an approved portion of the disk outside the filesystem.
    tail = target % before["allocationGroupBlocks"]
    volume.require(tail == 0 or tail >= 64)
    volume.require(time.time() < deadline)
    volume.create_file(root, prefix + ".intent.json", volume.encode(request), 0o600)
    original_records(root, request)
    volume.require(mounted(fd, mount_fd, current, system, wants, deadline) == identity)
    volume.require(geometry(mount_fd, current["filesystemUUID"]) == before)
    volume.absent(root, prefix + ".result.json")
    volume.require(volume.read_file(root, prefix + ".intent.json", 8192, 0o600) == volume.encode(request))
    volume.require(time.time() < deadline)
    # This pinned mount descriptor, not a reopened path, selects the filesystem.
    # An exception or lost session preserves intent and cannot redispatch.
    argument = struct.pack("<QI4x", target, before["inodePercent"])
    volume.require(fcntl.ioctl(mount_fd, 0x4010586E, argument) == 0)
    volume.require(time.time() < deadline)
    after = geometry(mount_fd, current["filesystemUUID"])
    expected = dict(before, dataBlocks=target)
    volume.require(after == expected)
    volume.require(mounted(fd, mount_fd, current, system, wants, deadline) == identity)
    original_records(root, request)
    receipt = growth_receipt(request, current, identity, after, "HostVolumeGrownV1")
    volume.require(time.time() < deadline)
    volume.create_file(root, prefix + ".result.json", volume.encode(receipt), 0o600)
    return receipt


def verify(request, current, deadline, root, system, wants, fd, mount_fd, expected):
    original_records(root, request)
    prefix = ".volume-growth-" + request["operationId"]
    volume.require(volume.read_file(root, prefix + ".intent.json", 8192, 0o600) == volume.encode(request))
    raw = volume.read_file(root, prefix + ".result.json", 8192, 0o600)
    volume.require(volume.digest(raw) == expected)
    identity = mounted(fd, mount_fd, current, system, wants, deadline)
    observed = geometry(mount_fd, current["filesystemUUID"])
    volume.require(observed["dataBlocks"] * observed["blockSize"] == request["newSizeBytes"])
    receipt = growth_receipt(request, current, identity, observed, "HostVolumeGrownV1")
    volume.require(raw == volume.encode(receipt))
    volume.require(mounted(fd, mount_fd, current, system, wants, deadline) == identity)
    receipt["schema"] = "HostVolumeGrowthVerifiedV1"
    volume.require(time.time() < deadline)
    return receipt


def main(args):
    volume.require(len(args) == 2 and args[0] in ["grow", "verify", "inspect"])
    volume.require((args[0] in ["grow", "inspect"] and args[1] == "-") or
                   (args[0] == "verify" and re.fullmatch(r"[0-9a-f]{64}", args[1]) is not None))
    volume.require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() == 0)
    volume.require(os.stat("/proc/self/ns/mnt").st_ino == os.stat("/proc/1/ns/mnt").st_ino)
    for number in [signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGALRM]:
        signal.signal(number, volume.interrupted)
    signal.setitimer(signal.ITIMER_REAL, 10)
    data = bytearray()
    while len(data) <= 8192:
        char = os.read(0, 1)
        volume.require(char != b"")
        if char == b"\n":
            break
        data.extend(char)
    volume.require(len(data) <= 8192)
    request = json.loads(data, object_pairs_hook=volume.unique)
    volume.require(volume.encode(request) == data)
    current, deadline = validate(request)
    signal.setitimer(signal.ITIMER_REAL, deadline - time.time())
    threading.Thread(target=volume.heartbeat, daemon=True).start()
    volume.require(volume.metadata("project/project-id") == current["project"])
    volume.require(volume.metadata("instance/id") == current["instanceId"])
    volume.require(re.fullmatch(r"projects/[1-9][0-9]*/zones/" + re.escape(current["zone"]), volume.metadata("instance/zone")) is not None)
    opened = []
    try:
        for path in [current["stack"], "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants"]:
            opened.append(volume.directory(path))
        root, system, wants = opened
        volume.require(stat.S_IMODE(os.fstat(root).st_mode) == 0o700)
        fd = os.open("/dev/disk/by-id/google-" + current["deviceName"], os.O_RDONLY | os.O_NONBLOCK)
        opened.append(fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        mount_fd = volume.directory(current["mountPoint"])
        opened.append(mount_fd)
        if args[0] == "inspect":
            result = inspect(request, current, deadline, root, system, wants, fd, mount_fd)
        elif args[0] == "grow":
            result = grow(request, current, deadline, root, system, wants, fd, mount_fd)
        else:
            result = verify(request, current, deadline, root, system, wants, fd, mount_fd, args[1])
        volume.require(time.time() < deadline)
        os.write(1, volume.encode(result) + b"\n")
    finally:
        for descriptor in reversed(opened):
            os.close(descriptor)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except BaseException:
        sys.stderr.write("volume growth refused or incomplete; preserve intent and investigate\n")
        sys.exit(1)
