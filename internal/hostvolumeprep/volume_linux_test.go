// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostvolumeprep

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Guard tests use synthetic block observations; they never format a device.

func testRequest() request {
	return request{Schema: "HostVolumeRequestV1", OperationID: "op-0123456789abcdef", Project: "example-project",
		Zone: "us-central1-a", InstanceID: "12345", DiskID: "67890", DeviceName: "example-data",
		SizeBytes: 20 << 30, Stack: "/opt/ctrldb-test", MountPoint: "/srv/example-data",
		FilesystemUUID: "12345678-1234-4567-89ab-123456789abc",
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(expiryLayout)}
}

// restore puts every replaced seam back after the test.
func restore(t *testing.T) {
	t.Helper()
	saved := struct {
		inspectDevice   func(int, request) (string, string, error)
		checkFilesystem func(int, request) error
		runCommand      func(time.Time, []string, *os.File) ([]byte, error)
		readMountRows   func() ([]mountRow, error)
		uuidDevice      func(string) (uint64, error)
		createFile      func(int, string, []byte, uint32) error
		readFile        func(int, string, int, uint32) ([]byte, error)
		absent          func(int, string) error
		openDirectory   func(string) (int, error)
		noFstabConflict func(int, request) error
		verifyMount     func(int, request, int, int, string, []byte, time.Time) (string, string, error)
		mounted         func(int, int, request, int, int, time.Time) (identity, error)
		xfsGeometry     func(int) ([]byte, error)
		xfsGrowData     func(int, []byte) error
		small           func(string, int) ([]byte, error)
		fstat           func(int) (unix.Stat_t, error)
		statPath        func(string) (unix.Stat_t, error)
		evalSymlinks    func(string) (string, error)
		pathExists      func(string) bool
		readDir         func(string) (int, []string, error)
		closeFd         func(int) error
		abort           func(string)
	}{inspectDevice, checkFilesystem, runCommand, readMountRows, uuidDevice, createFile, readFile, absent, openDirectory,
		noFstabConflict, verifyMount, mounted, xfsGeometry, xfsGrowData, small, fstat, statPath, evalSymlinks, pathExists, readDir, closeFd, abort}
	t.Cleanup(func() {
		inspectDevice, checkFilesystem, runCommand, readMountRows = saved.inspectDevice, saved.checkFilesystem, saved.runCommand, saved.readMountRows
		uuidDevice, createFile, readFile, absent, openDirectory = saved.uuidDevice, saved.createFile, saved.readFile, saved.absent, saved.openDirectory
		noFstabConflict, verifyMount, mounted, xfsGeometry, xfsGrowData = saved.noFstabConflict, saved.verifyMount, saved.mounted, saved.xfsGeometry, saved.xfsGrowData
		small, fstat, statPath, evalSymlinks, pathExists, readDir, closeFd, abort = saved.small, saved.fstat, saved.statPath, saved.evalSymlinks, saved.pathExists, saved.readDir, saved.closeFd, saved.abort
	})
}

// twoDescriptions opens one temporary file twice: distinct open file
// descriptions exercise real BSD lock compatibility, as udev's probe does.
func twoDescriptions(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "device")
	original, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = original.Close(); _ = reader.Close() })
	if err := unix.Flock(int(original.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return original, reader
}

func rdevOf(t *testing.T, fd int) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	return st.Rdev
}

func TestUdevCanProbeWithoutAdmittingAnotherFormatter(t *testing.T) {
	restore(t)
	original, reader := twoDescriptions(t)
	fd, other := int(original.Fd()), int(reader.Fd())
	if err := unix.Flock(other, unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("shared lock admitted while formatting", err)
	}
	var commands [][]string
	inspectDevice = func(int, request) (string, string, error) { return "8:16", "/sys/devices/synthetic", nil }
	runCommand = func(_ time.Time, args []string, _ *os.File) ([]byte, error) {
		commands = append(commands, args)
		if err := unix.Flock(other, unix.LOCK_SH|unix.LOCK_NB); err != nil {
			t.Fatal("udev could not probe", err)
		}
		_ = unix.Flock(other, unix.LOCK_UN)
		if err := unix.Flock(other, unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatal("another formatter admitted", err)
		}
		return nil, nil
	}
	checked := 0
	checkFilesystem = func(int, request) error {
		checked++
		if err := unix.Flock(other, unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatal("exclusive custody not reacquired", err)
		}
		return nil
	}
	uuidDevice = func(string) (uint64, error) { return rdevOf(t, fd), nil }
	if err := publishFilesystem(fd, testRequest(), "/sys/devices/synthetic", time.Now().Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"/usr/bin/udevadm", "trigger", "--action=change", "--", "/sys/devices/synthetic"}, {"/usr/bin/udevadm", "settle", "--timeout=10"}}
	if !slices.EqualFunc(commands, want, slices.Equal) || checked != 1 {
		t.Fatal("unexpected publication", commands, checked)
	}
}

func TestUdevFailureOrLockContentionStopsPublication(t *testing.T) {
	for _, failure := range []string{"trigger", "settle", "relock"} {
		t.Run(failure, func(t *testing.T) {
			restore(t)
			original, reader := twoDescriptions(t)
			fd, other := int(original.Fd()), int(reader.Fd())
			var commands []string
			inspectDevice = func(int, request) (string, string, error) { return "8:16", "/sys/devices/synthetic", nil }
			runCommand = func(_ time.Time, args []string, _ *os.File) ([]byte, error) {
				commands = append(commands, args[1])
				if args[1] == failure {
					return nil, errors.New("synthetic interrupted udev command")
				}
				if failure == "relock" && args[1] == "settle" {
					if err := unix.Flock(other, unix.LOCK_SH|unix.LOCK_NB); err != nil {
						t.Fatal(err)
					}
				}
				return nil, nil
			}
			checkFilesystem = func(int, request) error { t.Fatal("filesystem checked after failure"); return nil }
			if publishFilesystem(fd, testRequest(), "/sys/devices/synthetic", time.Now().Add(30*time.Second)) == nil {
				t.Fatal("publication continued")
			}
			want := []string{"trigger", "settle"}
			if failure == "trigger" {
				want = want[:1]
			}
			if !slices.Equal(commands, want) {
				t.Fatal(commands)
			}
		})
	}
}

func TestUdevPublicationRechecksOriginalDeviceAndUUID(t *testing.T) {
	for _, failure := range []string{"device", "uuid", "alias"} {
		t.Run(failure, func(t *testing.T) {
			restore(t)
			original, _ := twoDescriptions(t)
			fd := int(original.Fd())
			calls := 0
			inspectDevice = func(int, request) (string, string, error) {
				calls++
				if calls == 2 && failure == "device" {
					return "8:16", "/sys/devices/other", nil
				}
				return "8:16", "/sys/devices/synthetic", nil
			}
			runCommand = func(time.Time, []string, *os.File) ([]byte, error) { return nil, nil }
			checkFilesystem = func(int, request) error {
				if failure == "uuid" {
					return errors.New("changed UUID")
				}
				return nil
			}
			uuidDevice = func(string) (uint64, error) {
				if failure == "alias" {
					return rdevOf(t, fd) + 1, nil
				}
				return rdevOf(t, fd), nil
			}
			if publishFilesystem(fd, testRequest(), "/sys/devices/synthetic", time.Now().Add(30*time.Second)) == nil {
				t.Fatal("changed identity accepted")
			}
		})
	}
}

func TestRequestRejectsAmbiguousScope(t *testing.T) {
	if deadline, err := validate(testRequest()); err != nil || !deadline.After(time.Now()) {
		t.Fatal("valid request rejected", err)
	}
	for name, change := range map[string]func(*request){
		"instance":   func(r *request) { r.InstanceID = "0123" },
		"disk":       func(r *request) { r.DiskID = "0" },
		"device":     func(r *request) { r.DeviceName = "data;mkfs" },
		"mount":      func(r *request) { r.MountPoint = "/" },
		"zero uuid":  func(r *request) { r.FilesystemUUID = "00000000-0000-0000-0000-000000000000" },
		"expired":    func(r *request) { r.ExpiresAt = "2000-01-01T00:00:00Z" },
		"too long":   func(r *request) { r.ExpiresAt = time.Now().UTC().Add(time.Hour).Format(expiryLayout) },
		"stack":      func(r *request) { r.Stack = "/opt/../root" },
		"size":       func(r *request) { r.SizeBytes = (20 << 30) + 1 },
		"schema":     func(r *request) { r.Schema = "HostVolumeRequestV2" },
		"huge id":    func(r *request) { r.InstanceID = "99999999999999999999" },
		"small size": func(r *request) { r.SizeBytes = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			r := testRequest()
			change(&r)
			if _, err := validate(r); err == nil {
				t.Fatal("ambiguous request accepted")
			}
		})
	}
	valid := testRequest()
	canonical := encode(valid)
	var decoded request
	if decodeCanonical(canonical, &decoded) != nil || decoded != valid {
		t.Fatal("canonical request rejected")
	}
	for name, raw := range map[string][]byte{
		"boolean size": bytes.Replace(canonical, []byte(`"sizeBytes":21474836480`), []byte(`"sizeBytes":true`), 1),
		"extra field":  bytes.Replace(canonical, []byte(`}`), []byte(`,"formatAnyway":true}`), 1),
		"duplicate":    bytes.Replace(canonical, []byte(`"diskId":"67890"`), []byte(`"diskId":"1","diskId":"67890"`), 1),
		"reordered":    bytes.Replace(bytes.Replace(canonical, []byte(`"project":"example-project",`), nil, 1), []byte(`{`), []byte(`{"project":"example-project",`), 1),
		"whitespace":   append(bytes.Clone(canonical[:len(canonical)-1]), []byte(" }")...),
	} {
		t.Run(name, func(t *testing.T) {
			var r request
			if decodeCanonical(raw, &r) == nil {
				t.Fatal("non-canonical request accepted", string(raw))
			}
		})
	}
}

func TestMountUnitUsesUUIDAndEscapedExactTarget(t *testing.T) {
	name, body := unit(testRequest())
	if name != `srv-example\x2ddata.mount` || !bytes.Contains(body, []byte("What=/dev/disk/by-uuid/12345678-1234-4567-89ab-123456789abc\n")) ||
		!bytes.Contains(body, []byte("Where=/srv/example-data\nType=xfs\n")) || bytes.Contains(body, []byte("nofail")) {
		t.Fatal(name, string(body))
	}
}

func TestBootAliasChildAndWrongFilesystemAreRefused(t *testing.T) {
	root := "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
	data := "21 20 8:16 / /srv/example-data rw,nodev,nosuid - xfs /dev/sdb rw\n"
	parse := func(text string) []mountRow {
		rows, err := parseMounts(text)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if id, err := volumeMount(parse(root+data), "/srv/example-data", "8:16", true); err != nil || id != "21" {
		t.Fatal("valid mount rejected", id, err)
	}
	if id, err := volumeMount(parse(root), "/srv/example-data", "8:16", false); err != nil || id != "" {
		t.Fatal("absent mount rejected", err)
	}
	for _, text := range []string{
		root + strings.Replace(data, "xfs", "ext4", 1),
		root + strings.Replace(data, "8:16", "8:1", 1),
		root + strings.Replace(data, "/srv/example-data rw", "/srv/example-data ro", 1),
		root + data + "22 20 8:16 / /alias rw - xfs /dev/sdb rw\n",
		root + data + "22 21 0:3 / /srv/example-data/hidden rw - tmpfs tmpfs rw\n",
	} {
		if _, err := volumeMount(parse(text), "/srv/example-data", "8:16", true); err == nil {
			t.Fatal("unsafe mount accepted", text)
		}
	}
	if _, err := volumeMount(parse(root+data), "/srv/example-data", "8:16", false); err == nil {
		t.Fatal("existing mount accepted for preparation")
	}
	for _, text := range []string{"", root[:len(root)-1], root + root, "20 1 8:1 / / rw ext4 /dev/sda1 rw\n", "x 1 8:1 / / rw - ext4 /dev/sda1 rw\n"} {
		if _, err := parseMounts(text); err == nil {
			t.Fatal("malformed mountinfo accepted", text)
		}
	}
}

func TestEffectiveUnitRejectsOverridesMasksOrUnloadedChanges(t *testing.T) {
	restore(t)
	name, _ := unit(testRequest())
	good := "LoadState=loaded\nFragmentPath=/etc/systemd/system/" + name + "\nDropInPaths=\nUnitFileState=enabled\nNeedDaemonReload=no\nTransient=no\n"
	output := good
	runCommand = func(time.Time, []string, *os.File) ([]byte, error) { return []byte(output), nil }
	if err := effectiveUnit(name, time.Now().Add(30*time.Second)); err != nil {
		t.Fatal("effective unit rejected", err)
	}
	for _, data := range []string{
		strings.Replace(good, "DropInPaths=\n", "DropInPaths=/etc/systemd/system/mount.d/override.conf\n", 1),
		strings.Replace(good, "LoadState=loaded", "LoadState=masked", 1),
		strings.Replace(good, "UnitFileState=enabled", "UnitFileState=disabled", 1),
		strings.Replace(good, "NeedDaemonReload=no", "NeedDaemonReload=yes", 1),
		strings.Replace(good, "/etc/systemd/system/", "/run/systemd/system/", 1),
		good + "LoadState=loaded\n",
		strings.Replace(good, "DropInPaths=\n", "", 1),
	} {
		output = data
		if effectiveUnit(name, time.Now().Add(30*time.Second)) == nil {
			t.Fatal("unsafe unit state accepted", data)
		}
	}
}

func TestExactWholeDeviceRejectsAliasSizePartitionAndBootDrift(t *testing.T) {
	for _, fault := range []string{"none", "alias", "size", "partition", "holders", "read-only", "boot", "not-disk", "not-block"} {
		t.Run(fault, func(t *testing.T) {
			restore(t)
			r := testRequest()
			device := unix.Stat_t{Mode: unix.S_IFBLK | 0o660, Uid: 0, Dev: 1, Ino: 100, Rdev: unix.Mkdev(8, 16)}
			if fault == "not-block" {
				device.Mode = unix.S_IFREG | 0o660
			}
			alias := device
			if fault == "alias" {
				alias.Ino++
			}
			files := map[string]string{"dev": "8:16\n", "uevent": "MAJOR=8\nDEVTYPE=disk\n", "size": strconv.FormatInt(r.SizeBytes/512, 10) + "\n", "ro": "0\n"}
			switch fault {
			case "size":
				files["size"] = "2048\n"
			case "read-only":
				files["ro"] = "1\n"
			case "not-disk":
				files["uevent"] = "DEVTYPE=partition\n"
			}
			fstat = func(int) (unix.Stat_t, error) { return device, nil }
			statPath = func(path string) (unix.Stat_t, error) {
				if path == "/" {
					if fault == "boot" {
						return unix.Stat_t{Dev: device.Rdev}, nil
					}
					return unix.Stat_t{Dev: unix.Mkdev(8, 1)}, nil
				}
				return alias, nil
			}
			evalSymlinks = func(string) (string, error) { return "/sys/devices/synthetic", nil }
			pathExists = func(string) bool { return fault == "partition" }
			readDir = func(path string) (int, []string, error) {
				if fault == "holders" && strings.HasSuffix(path, "/holders") {
					return 1, []string{"busy"}, nil
				}
				return 0, nil, nil
			}
			small = func(path string, _ int) ([]byte, error) {
				return []byte(files[path[strings.LastIndex(path, "/")+1:]]), nil
			}
			got, sysfs, err := inspectDevice(4, r)
			if fault == "none" {
				if err != nil || got != "8:16" || sysfs != "/sys/devices/synthetic" {
					t.Fatal("exact disk rejected", got, sysfs, err)
				}
			} else if err == nil {
				t.Fatal("drifted device accepted")
			}
		})
	}
}

// prepareGuard runs prepare with every host observation replaced and returns
// the commands it dispatched.
func prepareGuard(t *testing.T, signatures string, failedFormat bool) [][]string {
	t.Helper()
	restore(t)
	r := testRequest()
	var calls [][]string
	var writes []string
	absent = func(int, string) error { return nil }
	openDirectory = func(string) (int, error) { return 100, nil }
	closeFd = func(int) error { return nil }
	inspectDevice = func(int, request) (string, string, error) { return "8:16", "/sys/devices/synthetic", nil }
	readMountRows = func() ([]mountRow, error) { return parseMounts("20 1 8:1 / / rw - ext4 /dev/sda1 rw\n") }
	noFstabConflict = func(int, request) error { return nil }
	createFile = func(_ int, name string, data []byte, _ uint32) error {
		writes = append(writes, name)
		if !bytes.Equal(data, encode(r)) {
			t.Fatal("intent is not the canonical request")
		}
		return nil
	}
	runCommand = func(_ time.Time, args []string, _ *os.File) ([]byte, error) {
		calls = append(calls, args)
		switch {
		case args[0] == "/usr/sbin/wipefs":
			return []byte(signatures), nil
		case args[0] == "/usr/sbin/mkfs.xfs" && failedFormat:
			return nil, errors.New("synthetic lost response")
		}
		t.Fatal("unexpected mutation", args)
		return nil, nil
	}
	device, err := os.CreateTemp(t.TempDir(), "device")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = device.Close() }()
	name, body := unit(r)
	if _, err := prepare(r, time.Now().Add(30*time.Second), 1, 2, 3, device, name, body); err == nil {
		t.Fatal("preparation completed")
	}
	if failedFormat {
		if len(writes) != 1 || writes[0] != ".volume-op-0123456789abcdef.intent.json" {
			t.Fatal("intent not preserved before format", writes)
		}
	} else if len(writes) != 0 {
		t.Fatal("intent written despite signatures", writes)
	}
	return calls
}

func TestExistingOrUnknownSignatureNeverReachesIntentOrFormat(t *testing.T) {
	for _, signatures := range []string{`{"signatures":[{"type":"xfs"}]}`, `{"signatures":[],"unexpected":true}`, `{"signatures":[],"signatures":[]}`, ``, `{"signatures":null}`} {
		calls := prepareGuard(t, signatures, false)
		if len(calls) != 1 || !slices.Contains(calls[0], "--no-act") {
			t.Fatal("signature check did not stop preparation", signatures, calls)
		}
	}
	if noSignatures([]byte("{\n   \"signatures\": []\n}\n")) != nil {
		t.Fatal("wipefs's empty report rejected")
	}
}

func TestUncertainFormatPreservesIntentAndNeverRetriesOrMounts(t *testing.T) {
	calls := prepareGuard(t, `{"signatures":[]}`, true)
	want := []string{"/usr/sbin/mkfs.xfs", "-q", "-m", "crc=1,uuid=12345678-1234-4567-89ab-123456789abc", "/proc/self/fd/3"}
	if len(calls) != 2 || !slices.Equal(calls[1], want) || slices.Contains(calls[1], "-f") {
		t.Fatal("format retried, forced or followed by mount", calls)
	}
}

func TestMissingOrMalformedHeartbeatInterruptsWork(t *testing.T) {
	for name, input := range map[string]func() io.Reader{
		"silent": func() io.Reader { r, w, _ := os.Pipe(); t.Cleanup(func() { _ = r.Close(); _ = w.Close() }); return r },
		"closed": func() io.Reader { return bytes.NewReader(nil) },
		"wrong":  func() io.Reader { return strings.NewReader("x") },
	} {
		t.Run(name, func(t *testing.T) {
			restore(t)
			aborted := make(chan string, 1)
			abort = func(message string) { aborted <- message }
			done := make(chan struct{})
			go func() { heartbeat(input(), "synthetic stop", 50*time.Millisecond, nil); close(done) }()
			select {
			case message := <-aborted:
				if message != "synthetic stop" {
					t.Fatal(message)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("work continued without heartbeat")
			}
			<-done
		})
	}
	t.Run("steady", func(t *testing.T) {
		restore(t)
		abort = func(string) { t.Error("steady heartbeat aborted") }
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close(); _ = w.Close() }()
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { heartbeat(r, "synthetic stop", 200*time.Millisecond, stop); close(done) }()
		for range 5 {
			if _, err := w.Write([]byte(".")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		// Stop the watch before the seams are restored.
		close(stop)
		<-done
	})
}

func TestBoundedCommandKillsChildOnTimeoutOrOutputOverflow(t *testing.T) {
	// The children are shell built-ins and coreutils only; no block devices or
	// cloud APIs exist in this test.
	for _, script := range []string{"sleep 60", "head -c 70000 /dev/zero; sleep 60"} {
		start := time.Now()
		if _, err := runCommand(time.Now().Add(300*time.Millisecond), []string{"/bin/sh", "-c", script}, nil); err == nil {
			t.Fatal("unbounded command accepted", script)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("child outlived its bound", script)
		}
	}
	if out, err := runCommand(time.Now().Add(5*time.Second), []string{"/bin/sh", "-c", "echo ok"}, nil); err != nil || string(out) != "ok\n" {
		t.Fatal("bounded command failed", string(out), err)
	}
	if _, err := runCommand(time.Now().Add(5*time.Second), []string{"/bin/sh", "-c", "exit 3"}, nil); err == nil {
		t.Fatal("failed command accepted")
	}
	if _, err := runCommand(time.Now().Add(5*time.Second), []string{"sh", "-c", "true"}, nil); err == nil {
		t.Fatal("relative executable accepted")
	}
}

func TestRequestLineStopsAtNewlineWithoutConsumingHeartbeat(t *testing.T) {
	input := strings.NewReader("{\"a\":1}\n..")
	line, err := readRequestLine(input)
	rest, _ := io.ReadAll(input)
	if err != nil || string(line) != `{"a":1}` || string(rest) != ".." {
		t.Fatal(string(line), string(rest), err)
	}
	if _, err := readRequestLine(strings.NewReader(strings.Repeat("x", 9000))); err == nil {
		t.Fatal("oversized request accepted")
	}
	if _, err := readRequestLine(strings.NewReader("{}")); err == nil {
		t.Fatal("unterminated request accepted")
	}
}

func TestFilesystemRequiresXFSWithApprovedUUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device")
	block := make([]byte, 512)
	copy(block, "XFSB")
	uuid := []byte{0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x45, 0x67, 0x89, 0xab, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}
	copy(block[32:], uuid)
	for name, change := range map[string]func([]byte){"valid": func([]byte) {}, "magic": func(b []byte) { b[0] = 'Y' }, "uuid": func(b []byte) { b[40] ^= 1 }} {
		data := bytes.Clone(block)
		change(data)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		err = checkFilesystem(int(file.Fd()), testRequest())
		_ = file.Close()
		if (err == nil) != (name == "valid") {
			t.Fatal(name, err)
		}
	}
}
