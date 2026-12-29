// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostannounce

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

type event struct {
	kind, path string
	data       []byte
}

// fakeHost records every effect; mode injects one fault.
type fakeHost struct {
	mode   string
	events []event
	fds    map[int]string
	next   int
	key    string
	marker []byte
}

func newFakeHost(mode string) *fakeHost {
	wire := append([]byte{0, 0, 0, 0x0b, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0, 0, 0, 0x20}, make([]byte, 32)...)
	for i := range 32 {
		wire[19+i] = byte(i)
	}
	return &fakeHost{mode: mode, fds: map[int]string{}, next: 10, key: "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire) + " root@example\n"}
}

func (f *fakeHost) euid() int {
	if f.mode == "unprivileged" {
		return 1000
	}
	return 0
}

func (f *fakeHost) metadata(path string) (string, error) {
	values := map[string]string{"project/project-id": "fictional-project", "instance/name": "fictional-vm",
		"instance/zone": "projects/123/zones/us-central1-a", "instance/id": "1234567890123456789"}
	switch f.mode {
	case "wrong-instance":
		values["instance/name"] = "foreign-vm"
	case "wrong-id":
		values["instance/id"] = "01"
	case "wrong-zone":
		values["instance/zone"] = "projects/123/zones/us-east1-b"
	case "metadata-error":
		return "", errors.New("synthetic metadata failure")
	}
	return values[path], nil
}

func (f *fakeHost) lstat(path string) (FileInfo, error) {
	if path == markerFile {
		if f.marker == nil {
			return FileInfo{}, errors.New("no marker")
		}
		return FileInfo{Regular: true, Perm: 0o600, Size: int64(len(f.marker))}, nil
	}
	perm := uint32(0o755)
	if path == markerDirectory && f.mode == "writable-marker-directory" {
		perm = 0o777
	}
	if f.mode == "writable-parent" {
		perm = 0o777
	}
	return FileInfo{Directory: true, Perm: perm}, nil
}

func (f *fakeHost) open(path string, flags int) (int, error) {
	if f.mode == "no-serial" && path == serialDevice {
		return -1, errors.New("synthetic missing serial port")
	}
	f.next++
	f.fds[f.next] = path
	f.events = append(f.events, event{"open", path, []byte{byte(flags)}})
	return f.next, nil
}

func (f *fakeHost) fstat(fd int) (FileInfo, error) {
	path := f.fds[fd]
	if path == serialDevice {
		minor := uint32(67)
		if f.mode == "wrong-device" {
			minor = 66
		}
		return FileInfo{CharDevice: true, Perm: 0o620, Major: 4, Minor: minor}, nil
	}
	if path == markerFile {
		i := FileInfo{Regular: true, Perm: 0o600, Size: int64(len(f.marker))}
		switch f.mode {
		case "readable-marker":
			i.Perm = 0o644
		case "unowned-marker":
			i.UID = 1000
		}
		return i, nil
	}
	i := FileInfo{Regular: true, Perm: 0o644, Size: int64(len(f.key))}
	if f.mode == "unowned-key" {
		i.UID = 1000
	}
	if f.mode == "writable-key" {
		i.Perm = 0o666
	}
	return i, nil
}

func (f *fakeHost) read(fd int, _ int) ([]byte, error) {
	if f.fds[fd] == markerFile {
		return bytes.Clone(f.marker), nil
	}
	if f.mode == "rsa-key" {
		return []byte("ssh-rsa AAAAB3NzaC1yc2E root@example\n"), nil
	}
	return []byte(f.key), nil
}

func (f *fakeHost) write(fd int, data []byte) (int, error) {
	path := f.fds[fd]
	f.events = append(f.events, event{"write", path, bytes.Clone(data)})
	if (f.mode == "partial-serial" && path == serialDevice) || (f.mode == "partial-intent" && path == markerFile) {
		return len(data) - 1, nil
	}
	return len(data), nil
}

func (f *fakeHost) mkdir(path string) error {
	if f.mode == "repeat" {
		return errors.New("existing intent")
	}
	f.events = append(f.events, event{"mkdir", path, nil})
	return nil
}

func (f *fakeHost) fsync(fd int) error {
	f.events = append(f.events, event{"fsync", f.fds[fd], nil})
	return nil
}

func (f *fakeHost) close(fd int) error {
	f.events = append(f.events, event{"close", f.fds[fd], nil})
	return nil
}

func (f *fakeHost) clearOutputProcessing(fd int) error {
	f.events = append(f.events, event{"termios", f.fds[fd], nil})
	return nil
}

func (f *fakeHost) index(kind, path string) int {
	return slices.IndexFunc(f.events, func(e event) bool { return e.kind == kind && e.path == path })
}

var validScope = Scope{Project: "fictional-project", Zone: "us-central1-a", Name: "fictional-vm", Nonce: strings.Repeat("a", 64)}

func TestOneCanonicalAnnouncementAfterDurableIntent(t *testing.T) {
	h := newFakeHost("valid")
	if err := announce(h, validScope); err != nil {
		t.Fatal(err)
	}
	var writes []event
	for _, e := range h.events {
		if e.kind == "write" {
			writes = append(writes, e)
		}
	}
	if len(writes) != 2 || writes[0].path != markerFile || writes[1].path != serialDevice || !bytes.Equal(writes[0].data, writes[1].data) {
		t.Fatal("expected one marker and one serial write of the same record", writes)
	}
	serial := slices.IndexFunc(h.events, func(e event) bool { return e.kind == "write" && e.path == serialDevice })
	for _, path := range []string{"/var/lib", markerFile, markerDirectory} {
		if i := h.index("fsync", path); i < 0 || i > serial {
			t.Fatal("durable intent not synced before the serial write", path)
		}
	}
	if i := h.index("termios", serialDevice); i < 0 || i > serial {
		t.Fatal("output processing not cleared before the serial write")
	}
	var value record
	if json.Unmarshal(writes[1].data, &value) != nil || value.Schema != "BootstrapHostKeyV1" || value.Nonce != validScope.Nonce || value.InstanceID != "1234567890123456789" {
		t.Fatal("unexpected record", string(writes[1].data))
	}
	canonical, _ := json.Marshal(value)
	if !bytes.Equal(append(canonical, '\n'), writes[1].data) || !strings.HasPrefix(value.PublicKey, "ssh-ed25519 ") || !strings.HasSuffix(value.PublicKey, "\n") {
		t.Fatal("record is not canonical", string(writes[1].data))
	}
}

// Compute Engine clears the serial output when a VM is stopped and started, so
// each later boot repeats the first boot's record and nothing else.
func TestLaterBootRepeatsOnlyTheRecordedAnnouncement(t *testing.T) {
	first := newFakeHost("valid")
	if err := announce(first, validScope); err != nil {
		t.Fatal(err)
	}
	recorded := first.events[first.index("write", markerFile)].data
	for _, mode := range []string{"valid", "changed-key", "changed-marker", "other-nonce", "readable-marker", "unowned-marker", "writable-marker-directory", "wrong-instance"} {
		t.Run(mode, func(t *testing.T) {
			h, scope := newFakeHost(mode), validScope
			h.marker = bytes.Clone(recorded)
			switch mode {
			case "changed-key":
				wire := append(bytes.Clone(keyPrefix), bytes.Repeat([]byte{7}, 32)...)
				h.key = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire) + " root@example\n"
			case "changed-marker":
				h.marker[len(h.marker)/2] ^= 1
			case "other-nonce":
				scope.Nonce = strings.Repeat("b", 64)
			}
			err := announce(h, scope)
			serial := 0
			for _, e := range h.events {
				switch {
				case e.kind == "mkdir" || e.kind == "write" && e.path != serialDevice:
					t.Fatal("later boot changed the first boot's record")
				case e.kind == "write":
					serial++
					if !bytes.Equal(e.data, recorded) {
						t.Fatal("later boot announced something else")
					}
				}
			}
			if (err == nil) != (mode == "valid") || (serial == 1) != (mode == "valid") {
				t.Fatal("wrong later announcement decision", err, serial)
			}
		})
	}
}

func TestInvalidScopeOrPermissionsNeverWriteSerial(t *testing.T) {
	for _, mode := range []string{"wrong-instance", "wrong-id", "wrong-zone", "metadata-error", "unowned-key", "writable-key", "writable-parent",
		"repeat", "unprivileged", "wrong-device", "partial-intent", "rsa-key", "no-serial"} {
		t.Run(mode, func(t *testing.T) {
			h := newFakeHost(mode)
			if announce(h, validScope) == nil {
				t.Fatal("announcement accepted")
			}
			if slices.ContainsFunc(h.events, func(e event) bool { return e.kind == "write" && e.path == serialDevice }) {
				t.Fatal("serial port written")
			}
		})
	}
}

func TestPartialSerialWriteIsNotRetried(t *testing.T) {
	h := newFakeHost("partial-serial")
	if announce(h, validScope) == nil {
		t.Fatal("partial serial write accepted")
	}
	count := 0
	for _, e := range h.events {
		if e.kind == "write" && e.path == serialDevice {
			count++
		}
	}
	if count != 1 {
		t.Fatal("serial write retried", count)
	}
}

func TestArgumentsAreExact(t *testing.T) {
	good := []string{"--project", validScope.Project, "--zone", validScope.Zone, "--name", validScope.Name, "--nonce", validScope.Nonce}
	if s, err := ParseArgs(good); err != nil || s != validScope {
		t.Fatal("valid arguments rejected", err)
	}
	for _, args := range [][]string{
		good[:6],
		append(slices.Clone(good), "--extra"),
		{"--zone", validScope.Zone, "--project", validScope.Project, "--name", validScope.Name, "--nonce", validScope.Nonce},
		{"--project", "Bad;project", "--zone", validScope.Zone, "--name", validScope.Name, "--nonce", validScope.Nonce},
		{"--project", validScope.Project, "--zone", validScope.Zone, "--name", validScope.Name, "--nonce", strings.Repeat("A", 64)},
	} {
		if _, err := ParseArgs(args); err == nil {
			t.Fatal("invalid arguments accepted", args)
		}
	}
}
