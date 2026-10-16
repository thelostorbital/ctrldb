# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Guard tests use synthetic block observations; they never format a device."""
import contextlib
import datetime
import fcntl
import importlib.util
import json
import os
import pathlib
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

spec = importlib.util.spec_from_file_location("volume", pathlib.Path(__file__).with_name("volume.py"))
volume = importlib.util.module_from_spec(spec)
spec.loader.exec_module(volume)


def request():
    expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=1)
    return dict(schema="HostVolumeRequestV1", operationId="op-0123456789abcdef", project="example-project",
                zone="us-central1-a", instanceId="12345", diskId="67890", deviceName="example-data",
                sizeBytes=20 << 30, stack="/opt/ctrldb-test", mountPoint="/srv/example-data",
                filesystemUUID="12345678-1234-4567-89ab-123456789abc", expiresAt=expiry.strftime("%Y-%m-%dT%H:%M:%SZ"))


class VolumeGuards(unittest.TestCase):
    def test_udev_can_probe_without_admitting_another_formatter(self):
        # Distinct file descriptions exercise real BSD lock compatibility,
        # including the shared lock taken by systemd-udevd on the device.
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "device"
            with path.open("w+b") as original, path.open("rb") as reader:
                fd, other = original.fileno(), reader.fileno()
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
                commands = []

                def run(args, _deadline):
                    commands.append(args)
                    fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    fcntl.flock(other, fcntl.LOCK_UN)
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

                def filesystem(_fd, _request):
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)

                with mock.patch.object(volume, "inspect_device", return_value=("8:16", "/sys/devices/synthetic")), \
                     mock.patch.object(volume, "command", side_effect=run), \
                     mock.patch.object(volume, "filesystem", side_effect=filesystem) as checked, \
                     mock.patch.object(volume.os, "stat", return_value=SimpleNamespace(st_rdev=os.fstat(fd).st_rdev)):
                    volume.publish_filesystem(fd, request(), "/sys/devices/synthetic", time.time() + 30)
                self.assertEqual(commands, [["/usr/bin/udevadm", "trigger", "--action=change", "--", "/sys/devices/synthetic"],
                                            ["/usr/bin/udevadm", "settle", "--timeout=10"]])
                checked.assert_called_once()

    def test_udev_failure_or_lock_contention_stops_publication(self):
        for failure in ["trigger", "settle", "relock"]:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "device"
                with path.open("w+b") as original, path.open("rb") as reader:
                    fd, other = original.fileno(), reader.fileno()
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    commands = []

                    def run(args, _deadline):
                        commands.append(args[1])
                        if args[1] == failure:
                            raise InterruptedError("synthetic interrupted udev command")
                        if failure == "relock" and args[1] == "settle":
                            fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)

                    with mock.patch.object(volume, "inspect_device", return_value=("8:16", "/sys/devices/synthetic")), \
                         mock.patch.object(volume, "command", side_effect=run), \
                         mock.patch.object(volume, "filesystem") as checked:
                        with self.assertRaises((InterruptedError, BlockingIOError)):
                            volume.publish_filesystem(fd, request(), "/sys/devices/synthetic", time.time() + 30)
                    checked.assert_not_called()
                    self.assertEqual(commands, ["trigger"] if failure == "trigger" else ["trigger", "settle"])

    def test_udev_publication_rechecks_original_device_and_uuid(self):
        for failure in ["device", "uuid", "alias"]:
            with self.subTest(failure=failure), tempfile.TemporaryFile() as original:
                fd = original.fileno()
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                observations = [("8:16", "/sys/devices/synthetic"),
                                ("8:16", "/sys/devices/other" if failure == "device" else "/sys/devices/synthetic")]
                with mock.patch.object(volume, "inspect_device", side_effect=observations), \
                     mock.patch.object(volume, "command"), \
                     mock.patch.object(volume, "filesystem", side_effect=ValueError("changed UUID") if failure == "uuid" else None), \
                     mock.patch.object(volume.os, "stat", return_value=SimpleNamespace(st_rdev=os.fstat(fd).st_rdev + 1)):
                    with self.assertRaises(ValueError):
                        volume.publish_filesystem(fd, request(), "/sys/devices/synthetic", time.time() + 30)

    def test_request_rejects_ambiguous_scope(self):
        self.assertGreater(volume.validate(request()), time.time())
        cases = {"instanceId": "0123", "diskId": "0", "deviceName": "data;mkfs", "mountPoint": "/",
                 "sizeBytes": True, "filesystemUUID": "00000000-0000-0000-0000-000000000000",
                 "expiresAt": "2000-01-01T00:00:00Z", "stack": "/opt/../root"}
        for key, value in cases.items():
            with self.subTest(key=key):
                changed = request()
                changed[key] = value
                with self.assertRaises(ValueError):
                    volume.validate(changed)
        extra = request()
        extra["formatAnyway"] = True
        with self.assertRaises(ValueError):
            volume.validate(extra)
        with self.assertRaises(ValueError):
            json.loads('{"diskId":"1","diskId":"2"}', object_pairs_hook=volume.unique)

    def test_mount_unit_uses_uuid_and_escaped_exact_target(self):
        name, body = volume.unit(request())
        self.assertEqual(name, "srv-example\\x2ddata.mount")
        self.assertIn(b"What=/dev/disk/by-uuid/12345678-1234-4567-89ab-123456789abc\n", body)
        self.assertIn(b"Where=/srv/example-data\nType=xfs\n", body)
        self.assertNotIn(b"nofail", body)

    def test_boot_alias_child_and_wrong_filesystem_are_refused(self):
        root = "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        data = "21 20 8:16 / /srv/example-data rw,nodev,nosuid - xfs /dev/sdb rw\n"
        self.assertEqual(volume.volume_mount(volume.mounts(root + data), "/srv/example-data", "8:16", True), "21")
        self.assertEqual(volume.volume_mount(volume.mounts(root), "/srv/example-data", "8:16", False), "")
        for text in [root + data.replace("xfs", "ext4"), root + data.replace("8:16", "8:1"),
                     root + data.replace("/srv/example-data rw", "/srv/example-data ro"),
                     root + data + "22 20 8:16 / /alias rw - xfs /dev/sdb rw\n",
                     root + data + "22 21 0:3 / /srv/example-data/hidden rw - tmpfs tmpfs rw\n"]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                volume.volume_mount(volume.mounts(text), "/srv/example-data", "8:16", True)
        with self.assertRaises(ValueError):
            volume.volume_mount(volume.mounts(root + data), "/srv/example-data", "8:16", False)

    def test_effective_unit_rejects_overrides_masks_or_unloaded_changes(self):
        name, _ = volume.unit(request())
        good = ("LoadState=loaded\nFragmentPath=/etc/systemd/system/" + name +
                "\nDropInPaths=\nUnitFileState=enabled\nNeedDaemonReload=no\nTransient=no\n").encode()
        with mock.patch.object(volume, "command", return_value=good):
            volume.effective_unit(name, time.time() + 30)
        for data in [good.replace(b"DropInPaths=\n", b"DropInPaths=/etc/systemd/system/mount.d/override.conf\n"),
                     good.replace(b"LoadState=loaded", b"LoadState=masked"),
                     good.replace(b"UnitFileState=enabled", b"UnitFileState=disabled"),
                     good.replace(b"NeedDaemonReload=no", b"NeedDaemonReload=yes"),
                     good.replace(b"/etc/systemd/system/", b"/run/systemd/system/"),
                     good + b"LoadState=loaded\n", good.replace(b"DropInPaths=\n", b"")]:
            with self.subTest(data=data), mock.patch.object(volume, "command", return_value=data):
                with self.assertRaises(ValueError):
                    volume.effective_unit(name, time.time() + 30)

    def test_exact_whole_device_rejects_alias_size_partition_and_boot_drift(self):
        for fault in ["none", "alias", "size", "partition", "holders", "read-only", "boot", "not-disk"]:
            value = request()
            device = SimpleNamespace(st_mode=stat.S_IFBLK | 0o660, st_uid=0, st_dev=1,
                                     st_ino=100, st_rdev=volume.os.makedev(8, 16))
            alias = SimpleNamespace(**vars(device))
            if fault == "alias":
                alias.st_ino += 1
            files = {"dev": b"8:16\n", "uevent": b"DEVTYPE=disk\n", "size": str(value["sizeBytes"] // 512).encode(), "ro": b"0\n"}
            if fault == "size":
                files["size"] = b"2048\n"
            if fault == "read-only":
                files["ro"] = b"1\n"
            if fault == "not-disk":
                files["uevent"] = b"DEVTYPE=partition\n"

            def observed(path):
                if path == "/":
                    return SimpleNamespace(st_dev=device.st_rdev if fault == "boot" else volume.os.makedev(8, 1))
                return alias

            def entries(path):
                return ["busy"] if fault == "holders" and path.endswith("/holders") else []

            with self.subTest(fault=fault), contextlib.ExitStack() as patches:
                patches.enter_context(mock.patch.object(volume.os, "fstat", return_value=device))
                patches.enter_context(mock.patch.object(volume.os, "stat", side_effect=observed))
                patches.enter_context(mock.patch.object(volume.os.path, "realpath", return_value="/sys/devices/synthetic"))
                patches.enter_context(mock.patch.object(volume.os.path, "exists", return_value=fault == "partition"))
                patches.enter_context(mock.patch.object(volume.os, "listdir", side_effect=entries))
                patches.enter_context(mock.patch.object(volume, "small", side_effect=lambda path: files[path.rsplit("/", 1)[1]]))
                if fault == "none":
                    self.assertEqual(volume.inspect_device(4, value), ("8:16", "/sys/devices/synthetic"))
                else:
                    with self.assertRaises(ValueError):
                        volume.inspect_device(4, value)

    def prepare_guard(self, signatures, failed_format=False):
        value = request()
        calls = []

        def run(args, _deadline, _fds=()):
            calls.append(args)
            if args[0] == "/usr/sbin/wipefs":
                return signatures
            if args[0] == "/usr/sbin/mkfs.xfs" and failed_format:
                raise InterruptedError("synthetic lost response")
            raise AssertionError("unexpected mutation")

        with contextlib.ExitStack() as patches:
            patches.enter_context(mock.patch.object(volume, "absent"))
            patches.enter_context(mock.patch.object(volume, "directory", return_value=100))
            patches.enter_context(mock.patch.object(volume, "inspect_device", return_value=("8:16", "/sys/devices/synthetic")))
            patches.enter_context(mock.patch.object(volume, "mount_rows", return_value=volume.mounts("20 1 8:1 / / rw - ext4 /dev/sda1 rw\n")))
            patches.enter_context(mock.patch.object(volume, "no_fstab_conflict"))
            writes = patches.enter_context(mock.patch.object(volume, "create_file"))
            patches.enter_context(mock.patch.object(volume.os, "close"))
            patches.enter_context(mock.patch.object(volume, "command", side_effect=run))
            with self.assertRaises((ValueError, InterruptedError)):
                volume.prepare(value, time.time() + 30, 1, 2, 3, 4, *volume.unit(value))
            self.assertEqual(writes.call_count, int(failed_format))
            if failed_format:
                self.assertTrue(writes.call_args.args[1].endswith(".intent.json"))
                self.assertEqual(writes.call_args.args[2], volume.encode(value))
        return calls

    def test_existing_or_unknown_signature_never_reaches_intent_or_format(self):
        for signatures in [b'{"signatures":[{"type":"xfs"}]}', b'{"signatures":[],"unexpected":true}',
                           b'{"signatures":[],"signatures":[]}']:
            with self.subTest(signatures=signatures):
                calls = self.prepare_guard(signatures)
                self.assertEqual(len(calls), 1)
                self.assertIn("--no-act", calls[0])

    def test_uncertain_format_preserves_intent_and_never_retries_or_mounts(self):
        calls = self.prepare_guard(b'{"signatures":[]}', True)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1], ["/usr/sbin/mkfs.xfs", "-q", "-m",
                                  "crc=1,uuid=12345678-1234-4567-89ab-123456789abc", "/proc/self/fd/4"])
        self.assertNotIn("-f", calls[1])

    def test_missing_or_malformed_heartbeat_interrupts_work(self):
        for ready, data in [([], b""), ([0], b""), ([0], b"x")]:
            with self.subTest(data=data), mock.patch.object(volume.select, "select", return_value=(ready, [], [])), \
                 mock.patch.object(volume.os, "read", return_value=data), mock.patch.object(volume.os, "kill") as kill:
                volume.heartbeat()
                kill.assert_called_once_with(volume.os.getpid(), signal.SIGTERM)

    def test_bounded_command_kills_child_on_timeout_or_output_overflow(self):
        # These children run Python only. No block devices or cloud APIs exist
        # in this test; capture the real Popen handle to prove termination.
        real_popen = subprocess.Popen
        for code in ["import time; time.sleep(60)", "print('x' * 70000)"]:
            children = []

            def launch(*args, **kwargs):
                child = real_popen(*args, **kwargs)
                children.append(child)
                return child

            start = time.monotonic()
            with self.subTest(code=code), mock.patch.object(volume.subprocess, "Popen", side_effect=launch):
                with self.assertRaises((ValueError, subprocess.TimeoutExpired)):
                    volume.command([sys.executable, "-c", code], time.time() + 0.3)
            self.assertLess(time.monotonic() - start, 3)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())


if __name__ == "__main__":
    unittest.main()
