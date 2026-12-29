// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostvolume observes a mounted data volume without formatting, mounting,
// repairing, changing ownership or writing database files. A guest observation
// cannot replace the controller's exact GCP disk-incarnation/attachment checks.
package hostvolume

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

var errVolume = errors.New("approved data volume unavailable, unsafe or changed")
var deviceName = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ValidUUID(value string) bool {
	return uuidPattern.MatchString(value) && value != "00000000-0000-0000-0000-000000000000"
}

type Receipt struct {
	DeviceName     string `json:"deviceName"`
	FilesystemUUID string `json:"filesystemUUID"`
	MountPoint     string `json:"mountPoint"`
	MountID        string `json:"mountId"`
	Device         string `json:"device"`
}
type Volume struct{ state *volume }
type volume struct {
	mu                        sync.Mutex
	root                      *os.Root
	directory, device         *os.File
	directoryInfo, deviceInfo os.FileInfo
	receipt                   Receipt
	closed                    bool
}

// Inspect only admits the supported native root host. FilesystemUUID must come
// from the approved creation/adoption evidence; guessing it from the observed
// volume would defeat this check. A UUID is not an immutable cloud resource ID.
func Inspect(ctx context.Context, layout hostlayout.Layout, name, filesystemUUID string) (*Volume, error) {
	if ctx == nil || ctx.Err() != nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || !layout.Valid() || !deviceName.MatchString(name) || !ValidUUID(filesystemUUID) {
		return nil, errVolume
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, errVolume
	}
	s := &volume{root: root, receipt: Receipt{DeviceName: name, FilesystemUUID: filesystemUUID, MountPoint: layout.DataMount()}}
	result := &Volume{state: s}
	good := false
	defer func() {
		if !good {
			result.Close()
		}
	}()
	if s.checkDirectories() != nil {
		return nil, errVolume
	}
	s.directory, err = root.Open(strings.TrimPrefix(layout.DataMount(), "/"))
	if err != nil {
		return nil, errVolume
	}
	s.directoryInfo, err = s.directory.Stat()
	if err != nil {
		return nil, errVolume
	}
	s.device, err = root.Open(s.devicePath())
	if err != nil {
		return nil, errVolume
	}
	s.deviceInfo, err = s.device.Stat()
	if err != nil || s.deviceInfo.Mode()&os.ModeDevice == 0 || s.deviceInfo.Mode()&os.ModeCharDevice != 0 {
		return nil, errVolume
	}
	observed, err := s.observe(ctx)
	if err != nil {
		return nil, errVolume
	}
	s.receipt = observed
	if result.Revalidate(ctx) != nil {
		return nil, errVolume
	}
	good = true
	return result, nil
}
func (s *volume) devicePath() string { return "dev/disk/by-id/google-" + s.receipt.DeviceName }
func (s *volume) checkDirectories() error {
	names := []string{"."}
	current := ""
	for _, part := range strings.Split(strings.TrimPrefix(s.receipt.MountPoint, "/"), "/") {
		current = path.Join(current, part)
		names = append(names, current)
	}
	for _, name := range names {
		info, err := s.root.Lstat(name)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errVolume
		}
		file, err := s.root.Open(name)
		if err != nil {
			return errVolume
		}
		actual, statErr := file.Stat()
		uid, _, ownerErr := hostfs.Owner(file)
		closeErr := file.Close()
		if statErr != nil || ownerErr != nil || closeErr != nil || uid != 0 || !os.SameFile(info, actual) {
			return errVolume
		}
	}
	return nil
}
func (s *volume) observe(ctx context.Context) (Receipt, error) {
	if ctx.Err() != nil || s.checkDirectories() != nil {
		return Receipt{}, errVolume
	}
	current, err := s.root.Lstat(strings.TrimPrefix(s.receipt.MountPoint, "/"))
	if err != nil || !os.SameFile(current, s.directoryInfo) {
		return Receipt{}, errVolume
	}
	node, err := s.root.Stat(s.devicePath())
	if err != nil || !os.SameFile(node, s.deviceInfo) || node.Mode()&os.ModeDevice == 0 || node.Mode()&os.ModeCharDevice != 0 {
		return Receipt{}, errVolume
	}
	uid, _, err := hostfs.Owner(s.device)
	if err != nil || uid != 0 || node.Mode().Perm()&0002 != 0 {
		return Receipt{}, errVolume
	}
	fsdev, _, err := hostfs.Devices(s.directory)
	if err != nil {
		return Receipt{}, errVolume
	}
	_, rawdev, err := hostfs.Devices(s.device)
	if err != nil || rawdev == 0 || fsdev != rawdev {
		return Receipt{}, errVolume
	}
	info, err := readBounded(s.root, "proc/self/mountinfo", 1<<20)
	if err != nil {
		return Receipt{}, errVolume
	}
	selected, ok := dataMount(info, s.receipt.MountPoint, linuxDevice(rawdev))
	if !ok {
		return Receipt{}, errVolume
	}
	fdinfo, err := readBounded(s.root, "proc/self/fdinfo/"+strconv.FormatUint(uint64(s.directory.Fd()), 10), 4096)
	id, ok := descriptorMount(fdinfo)
	if err != nil || !ok || id != selected.id {
		return Receipt{}, errVolume
	}
	superblock := make([]byte, 512)
	if _, err := s.device.ReadAt(superblock, 0); err != nil || !matchesSuperblock(superblock, s.receipt.FilesystemUUID) || ctx.Err() != nil {
		return Receipt{}, errVolume
	}
	if s.confirmMount(ctx, selected) != nil {
		return Receipt{}, errVolume
	}
	observed := s.receipt
	observed.MountID = id
	observed.Device = selected.device
	return observed, nil
}

// Reopen the currently visible mount path after reading the superblock. The
// pinned descriptor alone could still refer to a detached or overmounted mount.
func (s *volume) confirmMount(ctx context.Context, expected mount) error {
	if s.checkDirectories() != nil {
		return errVolume
	}
	file, err := s.root.Open(strings.TrimPrefix(s.receipt.MountPoint, "/"))
	if err != nil {
		return errVolume
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !os.SameFile(info, s.directoryInfo) {
		return errVolume
	}
	data, err := readBounded(s.root, "proc/self/fdinfo/"+strconv.FormatUint(uint64(file.Fd()), 10), 4096)
	id, ok := descriptorMount(data)
	if err != nil || !ok || id != expected.id {
		return errVolume
	}
	data, err = readBounded(s.root, "proc/self/mountinfo", 1<<20)
	current, ok := dataMount(data, s.receipt.MountPoint, expected.device)
	if err != nil || !ok || current != expected || ctx.Err() != nil {
		return errVolume
	}
	node, err := s.root.Stat(s.devicePath())
	if err != nil || !os.SameFile(node, s.deviceInfo) || file.Close() != nil {
		return errVolume
	}
	return nil
}
func readBounded(root *os.Root, name string, limit int64) (string, error) {
	file, err := root.Open(name)
	if err != nil {
		return "", errVolume
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit || file.Close() != nil {
		return "", errVolume
	}
	return string(data), nil
}

// Read only the identifying fields of an already mounted XFS superblock. This
// is not a filesystem health check. The kernel handles filesystem features;
// this observer never attempts repair. The primary superblock begins at byte
// zero, with the filesystem UUID at byte 32.
// https://kernel.googlesource.com/pub/scm/fs/xfs/xfs-documentation/+/master/design/XFS_Filesystem_Structure/superblock.asciidoc
func matchesSuperblock(data []byte, uuid string) bool {
	if len(data) != 512 || !ValidUUID(uuid) || string(data[:4]) != "XFSB" {
		return false
	}
	return hex.EncodeToString(data[32:48]) == strings.ReplaceAll(uuid, "-", "")
}
func (v *Volume) Receipt() Receipt {
	if v == nil || v.state == nil {
		return Receipt{}
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Receipt{}
	}
	return s.receipt
}
func (v *Volume) Revalidate(ctx context.Context) error {
	if v == nil || v.state == nil || ctx == nil || ctx.Err() != nil {
		return errVolume
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVolume
	}
	observed, err := s.observe(ctx)
	if err != nil || observed != s.receipt {
		return errVolume
	}
	return nil
}
func (v *Volume) Close() {
	if v == nil || v.state == nil {
		return
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.directory != nil {
		_ = s.directory.Close()
	}
	if s.device != nil {
		_ = s.device.Close()
	}
	if s.root != nil {
		_ = s.root.Close()
	}
}
