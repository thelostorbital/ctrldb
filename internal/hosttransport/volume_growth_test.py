# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Synthetic kernel/SSH evidence only; no real filesystem is grown."""
import contextlib
import copy
import datetime
import importlib.util
import pathlib
import stat
import struct
import sys
import time
import unittest
from types import SimpleNamespace
from unittest import mock


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, pathlib.Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


volume = load("ctrldb_volume", "volume.py")
growth = load("ctrldb_volume_growth", "volume_growth.py")


def request():
    now = datetime.datetime.now(datetime.timezone.utc)
    original = dict(schema="HostVolumeRequestV1", operationId="op-0123456789abcdef", project="example-project",
                    zone="us-central1-a", instanceId="12345", diskId="67890", deviceName="example-data",
                    sizeBytes=20 << 30, stack="/opt/ctrldb-test", mountPoint="/srv/example-data",
                    filesystemUUID="12345678-1234-4567-89ab-123456789abc",
                    expiresAt=(now - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    receipt = dict(schema="HostVolumePreparedV1", requestSHA256=volume.digest(volume.encode(original)),
                   unitSHA256=volume.digest(volume.unit(original)[1]), filesystemUUID=original["filesystemUUID"],
                   device="8:16", mountId="100")
    return dict(schema="HostVolumeGrowthRequestV1", operationId="op-fedcba9876543210", originalRequest=original,
                originalReceipt=receipt, oldSizeBytes=20 << 30, newSizeBytes=40 << 30,
                expiresAt=(now + datetime.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))


def geometry_bytes(blocks=20 * (1 << 30) // 4096):
    raw = bytearray(256)
    agblocks = 5 * (1 << 30) // 4096
    struct.pack_into("<8I", raw, 0, 4096, 1, agblocks, (blocks + agblocks - 1) // agblocks, 16384, 512, 512, 25)
    struct.pack_into("<4Q", raw, 32, blocks, 0, 0, 1024)
    raw[64:80] = bytes.fromhex("123456781234456789ab123456789abc")
    struct.pack_into("<i", raw, 88, 5)
    return raw


class Guest:
    def __init__(self, value, fault="none"):
        self.value, self.fault = value, fault
        self.data = geometry_bytes()
        original = ".volume-" + value["originalRequest"]["operationId"]
        self.files = {original + ".intent.json": volume.encode(value["originalRequest"]),
                      original + ".result.json": volume.encode(value["originalReceipt"])}
        self.mutations, self.reads, self.mounts = 0, 0, 0

    def read(self, _root, name, _limit, _mode):
        return self.files[name]

    def absent(self, _root, name):
        volume.require(name not in self.files)

    def create(self, _root, name, data, _mode):
        self.absent(0, name)
        if self.fault == "intent-failure" or (self.fault == "result-failure" and name.endswith(".result.json")):
            raise OSError("synthetic fsync failure")
        self.files[name] = data

    def mounted(self, *_args):
        self.mounts += 1
        if self.fault == "mount-drift" and self.mounts > 1:
            return "8:32", "124"
        return "8:16", "123"

    def ioctl(self, fd, command, data, *args):
        volume.require(fd == 5)
        if command == 0x8100587E:
            volume.require(args == (True,) and len(data) == 256)
            self.reads += 1
            if self.fault == "geometry-drift" and self.reads == 2:
                struct.pack_into("<I", self.data, 28, 30)
            data[:] = self.data
            return 0
        volume.require(command == 0x4010586E and args == () and len(data) == 16)
        self.mutations += 1
        volume.require(data == struct.pack("<QI4x", self.value["newSizeBytes"] // 4096, 25))
        volume.require(".volume-growth-" + self.value["operationId"] + ".intent.json" in self.files)
        if self.fault != "no-growth":
            self.data = geometry_bytes(self.value["newSizeBytes"] // 4096)
        if self.fault == "interrupted":
            raise InterruptedError("synthetic uncertain kernel outcome")
        return 0

    def patch(self, stack):
        for obj, name, replacement in [(volume, "read_file", self.read), (volume, "absent", self.absent),
                                       (volume, "create_file", self.create), (growth, "mounted", self.mounted),
                                       (growth.fcntl, "ioctl", self.ioctl)]:
            stack.enter_context(mock.patch.object(obj, name, side_effect=replacement))


class GrowthGuards(unittest.TestCase):
    def test_inspection_checks_old_geometry_without_writes(self):
        for fault in ["none", "original", "geometry", "rounding", "geometry-drift", "mount-drift",
                      "expired", "intent-collision", "result-collision"]:
            value = request()
            original = copy.deepcopy(value)
            current, deadline = growth.validate(value)
            guest = Guest(value, fault)
            if fault == "original":
                guest.files[".volume-" + value["originalRequest"]["operationId"] + ".result.json"] = b"{}"
            if fault == "geometry":
                guest.data = geometry_bytes(value["newSizeBytes"] // 4096)
            if fault == "rounding":
                struct.pack_into("<II", guest.data, 8, 3495248, 2)
            if fault == "expired":
                deadline = time.time() - 1
            if fault in ["intent-collision", "result-collision"]:
                suffix = ".intent.json" if fault == "intent-collision" else ".result.json"
                guest.files[".volume-growth-" + value["operationId"] + suffix] = b"{}"
            before = dict(guest.files)
            def mounted(*args):
                self.assertEqual(args[2]["sizeBytes"], value["oldSizeBytes"])
                return guest.mounted(*args)
            with self.subTest(fault=fault), contextlib.ExitStack() as stack:
                guest.patch(stack)
                stack.enter_context(mock.patch.object(growth, "mounted", side_effect=mounted))
                stack.enter_context(mock.patch.object(volume, "create_file", side_effect=AssertionError("inspection wrote a file")))
                if fault == "none":
                    result = growth.inspect(value, current, deadline, 1, 2, 3, 4, 5)
                    self.assertEqual(result["schema"], "HostVolumeGrowthInspectedV1")
                    self.assertEqual(result["dataBlocks"] * result["blockSize"], value["oldSizeBytes"])
                    self.assertEqual(result["requestSHA256"], volume.digest(volume.encode(value)))
                    self.assertEqual(guest.reads, 2)
                else:
                    with self.assertRaises((ValueError, OSError)):
                        growth.inspect(value, current, deadline, 1, 2, 3, 4, 5)
                self.assertEqual(guest.mutations, 0)
                self.assertEqual(guest.files, before)
                self.assertEqual(value, original)

    def test_historical_evidence_does_not_renew_original_permission(self):
        value = request()
        current, deadline = growth.validate(value)
        self.assertEqual(current["sizeBytes"], 40 << 30)
        self.assertGreater(deadline, time.time())
        for key, replacement in [("operationId", value["originalRequest"]["operationId"]),
                                 ("oldSizeBytes", 19 << 30), ("newSizeBytes", 20 << 30),
                                 ("newSizeBytes", 65537 << 30), ("newSizeBytes", True),
                                 ("newSizeBytes", (40 << 30) + 1), ("expiresAt", "2000-01-01T00:00:00Z")]:
            changed = copy.deepcopy(value)
            changed[key] = replacement
            with self.subTest(key=key, replacement=replacement), self.assertRaises(ValueError):
                growth.validate(changed)
        for part, key, replacement in [("originalRequest", "diskId", "0"),
                                       ("originalRequest", "expiresAt", value["expiresAt"]),
                                       ("originalReceipt", "requestSHA256", "f" * 64),
                                       ("originalReceipt", "extra", True)]:
            changed = copy.deepcopy(value)
            changed[part][key] = replacement
            with self.subTest(part=part, key=key), self.assertRaises(ValueError):
                growth.validate(changed)

    def test_geometry_reads_kernel_abi_and_rejects_unhealthy_or_foreign_filesystem(self):
        uuid = request()["originalRequest"]["filesystemUUID"]
        for offset, form, value in [(0, "I", 1024), (32, "Q", 0), (40, "Q", 1), (56, "Q", 0),
                                    (64, "I", 0), (88, "i", 4), (112, "I", 1), (120, "Q", 1)]:
            raw = geometry_bytes()
            struct.pack_into("<" + form, raw, offset, value)

            def read(_fd, command, data, mutate):
                self.assertEqual((command, mutate, len(data)), (0x8100587E, True, 256))
                data[:] = raw
                return 0

            with self.subTest(offset=offset), mock.patch.object(growth.fcntl, "ioctl", side_effect=read), self.assertRaises(ValueError):
                growth.geometry(5, uuid)

    def test_pinned_mount_descriptor_must_match_current_device_and_mount_id(self):
        current, deadline = growth.validate(request())
        for fault in ["none", "device", "mount-id", "permissions"]:
            def observed(fd):
                if fd == 4:
                    return SimpleNamespace(st_rdev=16)
                return SimpleNamespace(st_dev=32 if fault == "device" else 16,
                                       st_mode=stat.S_IFDIR | (0o755 if fault == "permissions" else 0o700))

            descriptor = b"mnt_id:\t124\n" if fault == "mount-id" else b"mnt_id:\t123\n"
            with self.subTest(fault=fault), mock.patch.object(volume, "verify_mount", return_value=("8:16", "123")), \
                 mock.patch.object(growth.os, "fstat", side_effect=observed), mock.patch.object(volume, "small", return_value=descriptor):
                if fault == "none":
                    self.assertEqual(growth.mounted(4, 5, current, 2, 3, deadline), ("8:16", "123"))
                else:
                    with self.assertRaises(ValueError):
                        growth.mounted(4, 5, current, 2, 3, deadline)

    def test_growth_and_independent_verification_never_replay_mutation(self):
        value = request()
        current, deadline = growth.validate(value)
        guest = Guest(value)
        with contextlib.ExitStack() as stack:
            guest.patch(stack)
            receipt = growth.grow(value, current, deadline, 1, 2, 3, 4, 5)
            self.assertEqual(guest.mutations, 1)
            self.assertEqual(receipt["dataBlocks"] * receipt["blockSize"], 40 << 30)
            # Reboot since initial preparation may change the mount ID. The
            # current mount remains pinned across mutation and immediate verify.
            self.assertEqual(receipt["mountId"], "123")
            expected = volume.digest(volume.encode(receipt))
            verified = growth.verify(value, current, deadline, 1, 2, 3, 4, 5, expected)
            self.assertEqual(verified["schema"], "HostVolumeGrowthVerifiedV1")
            with self.assertRaises(ValueError):
                growth.grow(value, current, deadline, 1, 2, 3, 4, 5)
            self.assertEqual(guest.mutations, 1)
            with self.assertRaises(ValueError):
                growth.verify(value, current, deadline, 1, 2, 3, 4, 5, "f" * 64)
            guest.data = geometry_bytes()
            with self.assertRaises(ValueError):
                growth.verify(value, current, deadline, 1, 2, 3, 4, 5, expected)
            self.assertEqual(guest.mutations, 1)

    def test_partial_final_allocation_group_is_supported(self):
        value = request()
        value["newSizeBytes"] = 41 << 30
        current, deadline = growth.validate(value)
        guest = Guest(value)
        with contextlib.ExitStack() as stack:
            guest.patch(stack)
            receipt = growth.grow(value, current, deadline, 1, 2, 3, 4, 5)
            self.assertEqual(receipt["dataBlocks"] * receipt["blockSize"], 41 << 30)
            self.assertEqual(guest.mutations, 1)

    def test_preconditions_and_partial_outcomes_preserve_intent_without_retry(self):
        for fault in ["original", "geometry", "rounding", "intent-failure", "geometry-drift", "mount-drift",
                      "interrupted", "no-growth", "result-failure", "expired", "result-collision"]:
            value = request()
            current, deadline = growth.validate(value)
            guest = Guest(value, fault)
            if fault == "original":
                guest.files[".volume-" + value["originalRequest"]["operationId"] + ".result.json"] = b"{}"
            if fault == "geometry":
                guest.data = geometry_bytes(10 * (1 << 30) // 4096)
            if fault == "rounding":
                # The requested target would create a final AG of 16 blocks.
                struct.pack_into("<II", guest.data, 8, 3495248, 2)
            if fault == "expired":
                deadline = time.time() - 1
            if fault == "result-collision":
                guest.files[".volume-growth-" + value["operationId"] + ".result.json"] = b"{}"
            with self.subTest(fault=fault), contextlib.ExitStack() as stack:
                guest.patch(stack)
                with self.assertRaises((ValueError, OSError)):
                    growth.grow(value, current, deadline, 1, 2, 3, 4, 5)
                attempted = fault in ["interrupted", "no-growth", "result-failure"]
                self.assertEqual(guest.mutations, int(attempted))
                if attempted or fault in ["geometry-drift", "mount-drift"]:
                    prefix = ".volume-growth-" + value["operationId"]
                    self.assertEqual(guest.files[prefix + ".intent.json"], volume.encode(value))
                    self.assertNotIn(prefix + ".result.json", guest.files)
                    with self.assertRaises(ValueError):
                        growth.grow(value, current, deadline, 1, 2, 3, 4, 5)
                    self.assertEqual(guest.mutations, int(attempted))


if __name__ == "__main__":
    unittest.main()
