// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostannounce is the host-key producer. On the first boot of a fresh
// trusted image, before any untrusted workload, it checks the VM scope from
// instance metadata, reads the root-owned SSH Ed25519 host public key, durably
// records a create-only marker, and writes one BootstrapHostKeyV1 line to
// serial port 4 (/dev/ttyS3). The controller reads that line from the serial
// console output. Compute Engine clears that output when a VM is stopped and
// started (measured 23 Dec 2026), so every later boot writes the first boot's
// recorded line again, and only if the scope and host key are still the same.
// A write is never retried within one boot.
package hostannounce

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

var errAnnouncement = errors.New("bootstrap announcement refused or incomplete; investigate before any retry")

// Scope is the reviewed VM the announcement binds; Nonce is the plan's public
// review binding, never a credential.
type Scope struct {
	Project, Zone, Name, Nonce string
}

var (
	projectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	zonePattern    = regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]$`)
	namePattern    = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	noncePattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idPattern      = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	keyPrefix      = []byte{0, 0, 0, 0x0b, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0, 0, 0, 0x20}
)

func (s Scope) valid() bool {
	return projectPattern.MatchString(s.Project) && zonePattern.MatchString(s.Zone) && namePattern.MatchString(s.Name) && noncePattern.MatchString(s.Nonce)
}

// FileInfo is the subset of file metadata the producer checks.
type FileInfo struct {
	Directory, Regular, CharDevice bool
	Perm                           uint32
	UID                            uint32
	Size                           int64
	Major, Minor                   uint32
}

// Open flags understood by host implementations.
const (
	ReadOnly = iota
	ReadDirectory
	CreateExclusive
	WriteSerial
)

// host is the operating-system surface; the Linux implementation is the only
// production one. Every call is explicit so the order of durable effects is
// testable.
type host interface {
	euid() int
	metadata(path string) (string, error)
	lstat(path string) (FileInfo, error)
	open(path string, flags int) (int, error)
	fstat(fd int) (FileInfo, error)
	read(fd int, limit int) ([]byte, error)
	write(fd int, data []byte) (int, error)
	mkdir(path string) error
	fsync(fd int) error
	close(fd int) error
	clearOutputProcessing(fd int) error
}

type record struct {
	Schema     string `json:"schema"`
	InstanceID string `json:"instanceId"`
	Nonce      string `json:"nonce"`
	PublicKey  string `json:"publicKey"`
}

const (
	markerDirectory = "/var/lib/ctrldb-login-bootstrap"
	markerFile      = markerDirectory + "/announcement"
	hostKeyFile     = "/etc/ssh/ssh_host_ed25519_key.pub"
	serialDevice    = "/dev/ttyS3"
)

func announce(h host, s Scope) error {
	if h.euid() != 0 || !s.valid() {
		return errAnnouncement
	}
	for path, want := range map[string]string{"project/project-id": s.Project, "instance/name": s.Name} {
		if got, err := h.metadata(path); err != nil || got != want {
			return errAnnouncement
		}
	}
	zone, err := h.metadata("instance/zone")
	if err != nil || zone[strings.LastIndex(zone, "/")+1:] != s.Zone {
		return errAnnouncement
	}
	id, err := h.metadata("instance/id")
	if err != nil || !idPattern.MatchString(id) {
		return errAnnouncement
	}
	if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return errAnnouncement
	}
	// A first announcement is only valid before admitting any untrusted guest
	// workload; the trusted image and root-owned SSH directory remain creation
	// prerequisites.
	for _, parent := range []string{"/etc", "/etc/ssh", "/var", "/var/lib"} {
		if !protectedDirectory(h, parent) {
			return errAnnouncement
		}
	}
	public, err := readHostKey(h)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(record{"BootstrapHostKeyV1", id, s.Nonce, "ssh-ed25519 " + public + "\n"})
	if err != nil {
		return errAnnouncement
	}
	encoded = append(encoded, '\n')
	if _, err := h.lstat(markerFile); err == nil {
		// A later boot repeats exactly what the first boot recorded.
		if !recordedAnnouncement(h, encoded) {
			return errAnnouncement
		}
		return writeSerial(h, encoded)
	}
	// A durable create-only marker precedes the first announcement.
	if err := durableMarker(h, encoded); err != nil {
		return err
	}
	return writeSerial(h, encoded)
}

func protectedDirectory(h host, path string) bool {
	info, err := h.lstat(path)
	return err == nil && info.Directory && info.UID == 0 && info.Perm&0o022 == 0
}

// recordedAnnouncement reports whether the first boot's private marker holds
// exactly this record: the same VM, review nonce and host key.
func recordedAnnouncement(h host, encoded []byte) bool {
	if !protectedDirectory(h, markerDirectory) {
		return false
	}
	fd, err := h.open(markerFile, ReadOnly)
	if err != nil {
		return false
	}
	defer func() { _ = h.close(fd) }()
	info, err := h.fstat(fd)
	if err != nil || !info.Regular || info.UID != 0 || info.Perm != 0o600 || info.Size != int64(len(encoded)) {
		return false
	}
	data, err := h.read(fd, len(encoded)+1)
	return err == nil && bytes.Equal(data, encoded)
}

func readHostKey(h host) (string, error) {
	fd, err := h.open(hostKeyFile, ReadOnly)
	if err != nil {
		return "", errAnnouncement
	}
	defer func() { _ = h.close(fd) }()
	info, err := h.fstat(fd)
	if err != nil || !info.Regular || info.UID != 0 || info.Perm&0o022 != 0 || info.Size > 1024 {
		return "", errAnnouncement
	}
	data, err := h.read(fd, 1025)
	if err != nil || len(data) > 1024 {
		return "", errAnnouncement
	}
	for _, b := range data {
		if b >= 0x80 {
			return "", errAnnouncement
		}
	}
	fields := strings.Fields(string(data))
	if (len(fields) != 2 && len(fields) != 3) || fields[0] != "ssh-ed25519" {
		return "", errAnnouncement
	}
	wire, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil || base64.StdEncoding.EncodeToString(wire) != fields[1] || len(wire) != 51 || !bytes.HasPrefix(wire, keyPrefix) {
		return "", errAnnouncement
	}
	return fields[1], nil
}

func durableMarker(h host, encoded []byte) error {
	if h.mkdir(markerDirectory) != nil {
		return errAnnouncement
	}
	if syncDirectory(h, "/var/lib") != nil {
		return errAnnouncement
	}
	marker, err := h.open(markerFile, CreateExclusive)
	if err != nil {
		return errAnnouncement
	}
	n, err := h.write(marker, encoded)
	if err != nil || n != len(encoded) || h.fsync(marker) != nil {
		_ = h.close(marker)
		return errAnnouncement
	}
	if h.close(marker) != nil {
		return errAnnouncement
	}
	return syncDirectory(h, markerDirectory)
}

func syncDirectory(h host, path string) error {
	fd, err := h.open(path, ReadDirectory)
	if err != nil {
		return errAnnouncement
	}
	syncErr := h.fsync(fd)
	if h.close(fd) != nil || syncErr != nil {
		return errAnnouncement
	}
	return nil
}

func writeSerial(h host, encoded []byte) error {
	serial, err := h.open(serialDevice, WriteSerial)
	if err != nil {
		return errAnnouncement
	}
	defer func() { _ = h.close(serial) }()
	info, err := h.fstat(serial)
	if err != nil || !info.CharDevice || info.UID != 0 || info.Major != 4 || info.Minor != 67 {
		return errAnnouncement
	}
	if h.clearOutputProcessing(serial) != nil {
		return errAnnouncement
	}
	if n, err := h.write(serial, encoded); err != nil || n != len(encoded) {
		return errAnnouncement
	}
	return nil
}

// ParseArgs accepts exactly `--project P --zone Z --name N --nonce X`.
func ParseArgs(args []string) (Scope, error) {
	if len(args) != 8 || args[0] != "--project" || args[2] != "--zone" || args[4] != "--name" || args[6] != "--nonce" {
		return Scope{}, errAnnouncement
	}
	s := Scope{Project: args[1], Zone: args[3], Name: args[5], Nonce: args[7]}
	if !s.valid() {
		return Scope{}, errAnnouncement
	}
	return s, nil
}
