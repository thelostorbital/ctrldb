// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostvolumeprep

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// One-shot growth of the original mounted XFS filesystem. Cloud custody,
// recovery, cost approval and continuous ownership remain controller
// requirements. No formatter, mount command, rescan, repair or retry exists.

type growthRequest struct {
	Schema          string          `json:"schema"`
	OperationID     string          `json:"operationId"`
	OriginalRequest request         `json:"originalRequest"`
	OriginalReceipt preparedReceipt `json:"originalReceipt"`
	OldSizeBytes    int64           `json:"oldSizeBytes"`
	NewSizeBytes    int64           `json:"newSizeBytes"`
	ExpiresAt       string          `json:"expiresAt"`
}

type growthReceipt struct {
	Schema         string `json:"schema"`
	RequestSHA256  string `json:"requestSHA256"`
	FilesystemUUID string `json:"filesystemUUID"`
	Device         string `json:"device"`
	MountID        string `json:"mountId"`
	OldSizeBytes   int64  `json:"oldSizeBytes"`
	NewSizeBytes   int64  `json:"newSizeBytes"`
	BlockSize      int64  `json:"blockSize"`
	DataBlocks     int64  `json:"dataBlocks"`
}

type geometry struct {
	BlockSize, DataBlocks, AllocationGroupBlocks, InodePercent uint64
}

type identity struct{ device, mountID string }

// validateGrowth binds the new short-lived operation to the exact historical
// preparation. The original expiry is evidence, never renewed authority. It
// returns the current request (original fields, new expiry and new size).
func validateGrowth(g growthRequest) (request, time.Time, error) {
	fail := func() (request, time.Time, error) { return request{}, time.Time{}, errPrecondition }
	if g.Schema != "HostVolumeGrowthRequestV1" {
		return fail()
	}
	original := g.OriginalRequest
	current := original
	current.ExpiresAt = g.ExpiresAt
	deadline, err := validate(current)
	if err != nil {
		return fail()
	}
	previous, err := time.Parse(expiryLayout, original.ExpiresAt)
	if err != nil || previous.Format(expiryLayout) != original.ExpiresAt || !previous.Before(now()) {
		return fail()
	}
	if !operationPattern.MatchString(g.OperationID) || g.OperationID == original.OperationID {
		return fail()
	}
	old, grown := g.OldSizeBytes, g.NewSizeBytes
	if original.SizeBytes > old || old >= grown || grown > 65536<<30 || old%(1<<30) != 0 || grown%(1<<30) != 0 {
		return fail()
	}
	_, unitBody := unit(original)
	r := g.OriginalReceipt
	if r.Schema != "HostVolumePreparedV1" || r.RequestSHA256 != digest(encode(original)) || r.UnitSHA256 != digest(unitBody) ||
		r.FilesystemUUID != original.FilesystemUUID || !devicePattern.MatchString(r.Device) || !mountIDPattern.MatchString(r.MountID) {
		return fail()
	}
	current.SizeBytes = grown
	return current, deadline, nil
}

// readGeometry reads the kernel's full geometry ABI (no old-ABI fallback) and
// rejects an unhealthy, foreign or unexpected filesystem.
func readGeometry(fd int, expectedUUID string) (geometry, error) {
	raw, err := xfsGeometry(fd)
	if err != nil || len(raw) != 256 {
		return geometry{}, errPrecondition
	}
	u32 := func(offset int) uint64 { return uint64(binary.LittleEndian.Uint32(raw[offset:])) }
	u64 := func(offset int) uint64 { return binary.LittleEndian.Uint64(raw[offset:]) }
	block, agblocks, agcount, logblocks, sector, inode, imaxpct := u32(0), u32(8), u32(12), u32(16), u32(20), u32(24), u32(28)
	blocks, rtblocks, rtextents, logstart := u64(32), u64(40), u64(48), u64(56)
	version := int32(binary.LittleEndian.Uint32(raw[88:]))
	sick := u32(112)
	if hex.EncodeToString(raw[64:80]) != strings.ReplaceAll(expectedUUID, "-", "") {
		return geometry{}, errPrecondition
	}
	if block != 4096 || (sector != 512 && sector != 4096) || (inode != 256 && inode != 512 && inode != 1024 && inode != 2048) {
		return geometry{}, errPrecondition
	}
	if version != 5 || sick != 0 || !bytes.Equal(raw[120:], make([]byte, 136)) {
		return geometry{}, errPrecondition
	}
	if blocks == 0 || blocks > (65536<<30)/block || agblocks == 0 || agcount < 2 {
		return geometry{}, errPrecondition
	}
	if (agcount-1)*agblocks >= blocks || blocks > agcount*agblocks {
		return geometry{}, errPrecondition
	}
	if rtblocks != 0 || rtextents != 0 || logstart == 0 || logstart >= blocks || logblocks == 0 || logblocks >= blocks || imaxpct > 100 {
		return geometry{}, errPrecondition
	}
	return geometry{block, blocks, agblocks, imaxpct}, nil
}

// mounted checks the device and mount through verifyMount and that the pinned
// mount descriptor is that same current mount.
var mounted = func(fd, mountFd int, current request, system, wants int, deadline time.Time) (identity, error) {
	unitName, unitBody := unit(current)
	device, mountID, err := verifyMount(fd, current, system, wants, unitName, unitBody, deadline)
	if err != nil {
		return identity{}, err
	}
	deviceStat, err1 := fstat(fd)
	mountStat, err2 := fstat(mountFd)
	if err1 != nil || err2 != nil || mountStat.Dev != deviceStat.Rdev || perm(mountStat) != 0o700 {
		return identity{}, errPrecondition
	}
	if id, err := descriptorMountID(mountFd); err != nil || id != mountID {
		return identity{}, errPrecondition
	}
	return identity{device, mountID}, nil
}

func originalRecords(root int, g growthRequest) error {
	prefix := ".volume-" + g.OriginalRequest.OperationID
	intent, err := readFile(root, prefix+".intent.json", 8192, 0o600)
	if err != nil || !bytes.Equal(intent, encode(g.OriginalRequest)) {
		return errPrecondition
	}
	result, err := readFile(root, prefix+".result.json", 8192, 0o600)
	if err != nil || !bytes.Equal(result, encode(g.OriginalReceipt)) {
		return errPrecondition
	}
	return nil
}

func receiptFor(g growthRequest, current request, id identity, observed geometry, schema string) growthReceipt {
	return growthReceipt{schema, digest(encode(g)), current.FilesystemUUID, id.device, id.mountID,
		g.OldSizeBytes, g.NewSizeBytes, int64(observed.BlockSize), int64(observed.DataBlocks)}
}

func growthPrefix(g growthRequest) string { return ".volume-growth-" + g.OperationID }

func bothAbsent(root int, g growthRequest) error {
	for _, suffix := range []string{".intent.json", ".result.json"} {
		if err := absent(root, growthPrefix(g)+suffix); err != nil {
			return err
		}
	}
	return nil
}

// acceptableTail refuses a final allocation group below XFS_MIN_AG_BLOCKS (64
// in Linux v5.15): xfs_growfs_data_private would silently round it down.
func acceptableTail(targetBlocks uint64, before geometry) bool {
	tail := targetBlocks % before.AllocationGroupBlocks
	return tail == 0 || tail >= 64
}

// inspect checks, before the cloud resize, that the block device and XFS have
// the approved old size. It writes nothing.
func inspect(g growthRequest, current request, deadline time.Time, root, system, wants, fd, mountFd int) (growthReceipt, error) {
	fail := func() (growthReceipt, error) { return growthReceipt{}, errPrecondition }
	current.SizeBytes = g.OldSizeBytes
	if bothAbsent(root, g) != nil || originalRecords(root, g) != nil {
		return fail()
	}
	id, err := mounted(fd, mountFd, current, system, wants, deadline)
	if err != nil {
		return fail()
	}
	before, err := readGeometry(mountFd, current.FilesystemUUID)
	if err != nil || before.DataBlocks*before.BlockSize != uint64(g.OldSizeBytes) || !acceptableTail(uint64(g.NewSizeBytes)/before.BlockSize, before) {
		return fail()
	}
	if originalRecords(root, g) != nil {
		return fail()
	}
	if again, err := mounted(fd, mountFd, current, system, wants, deadline); err != nil || again != id {
		return fail()
	}
	if again, err := readGeometry(mountFd, current.FilesystemUUID); err != nil || again != before {
		return fail()
	}
	if bothAbsent(root, g) != nil || beforeDeadline(deadline) != nil {
		return fail()
	}
	return receiptFor(g, current, id, before, "HostVolumeGrowthInspectedV1"), nil
}

// grow dispatches the kernel growth at most once, through the pinned mount
// descriptor, after durable intent. An error or lost session preserves intent
// and cannot redispatch: a second run finds the intent and refuses.
func grow(g growthRequest, current request, deadline time.Time, root, system, wants, fd, mountFd int) (growthReceipt, error) {
	fail := func(err error) (growthReceipt, error) {
		if err == nil {
			err = errPrecondition
		}
		return growthReceipt{}, err
	}
	prefix := growthPrefix(g)
	if err := bothAbsent(root, g); err != nil {
		return fail(err)
	}
	if err := originalRecords(root, g); err != nil {
		return fail(err)
	}
	id, err := mounted(fd, mountFd, current, system, wants, deadline)
	if err != nil {
		return fail(err)
	}
	before, err := readGeometry(mountFd, current.FilesystemUUID)
	if err != nil || before.DataBlocks*before.BlockSize != uint64(g.OldSizeBytes) {
		return fail(err)
	}
	target := uint64(g.NewSizeBytes) / before.BlockSize
	if !acceptableTail(target, before) || beforeDeadline(deadline) != nil {
		return fail(nil)
	}
	if err := createFile(root, prefix+".intent.json", encode(g), 0o600); err != nil {
		return fail(err)
	}
	if err := originalRecords(root, g); err != nil {
		return fail(err)
	}
	if again, err := mounted(fd, mountFd, current, system, wants, deadline); err != nil || again != id {
		return fail(err)
	}
	if again, err := readGeometry(mountFd, current.FilesystemUUID); err != nil || again != before {
		return fail(err)
	}
	if err := absent(root, prefix+".result.json"); err != nil {
		return fail(err)
	}
	if intent, err := readFile(root, prefix+".intent.json", 8192, 0o600); err != nil || !bytes.Equal(intent, encode(g)) || beforeDeadline(deadline) != nil {
		return fail(err)
	}
	argument := make([]byte, 16)
	binary.LittleEndian.PutUint64(argument, target)
	binary.LittleEndian.PutUint32(argument[8:], uint32(before.InodePercent))
	if err := xfsGrowData(mountFd, argument); err != nil {
		return fail(err)
	}
	if err := beforeDeadline(deadline); err != nil {
		return fail(err)
	}
	expected := before
	expected.DataBlocks = target
	if after, err := readGeometry(mountFd, current.FilesystemUUID); err != nil || after != expected {
		return fail(err)
	}
	if again, err := mounted(fd, mountFd, current, system, wants, deadline); err != nil || again != id {
		return fail(err)
	}
	if err := originalRecords(root, g); err != nil {
		return fail(err)
	}
	receipt := receiptFor(g, current, id, expected, "HostVolumeGrownV1")
	if err := beforeDeadline(deadline); err != nil {
		return fail(err)
	}
	if err := createFile(root, prefix+".result.json", encode(receipt), 0o600); err != nil {
		return fail(err)
	}
	return receipt, nil
}

func verifyGrowth(g growthRequest, current request, deadline time.Time, root, system, wants, fd, mountFd int, expected string) (growthReceipt, error) {
	fail := func() (growthReceipt, error) { return growthReceipt{}, errPrecondition }
	prefix := growthPrefix(g)
	if originalRecords(root, g) != nil {
		return fail()
	}
	if intent, err := readFile(root, prefix+".intent.json", 8192, 0o600); err != nil || !bytes.Equal(intent, encode(g)) {
		return fail()
	}
	raw, err := readFile(root, prefix+".result.json", 8192, 0o600)
	if err != nil || digest(raw) != expected {
		return fail()
	}
	id, err := mounted(fd, mountFd, current, system, wants, deadline)
	if err != nil {
		return fail()
	}
	observed, err := readGeometry(mountFd, current.FilesystemUUID)
	if err != nil || observed.DataBlocks*observed.BlockSize != uint64(g.NewSizeBytes) {
		return fail()
	}
	receipt := receiptFor(g, current, id, observed, "HostVolumeGrownV1")
	if !bytes.Equal(raw, encode(receipt)) {
		return fail()
	}
	if again, err := mounted(fd, mountFd, current, system, wants, deadline); err != nil || again != id {
		return fail()
	}
	receipt.Schema = "HostVolumeGrowthVerifiedV1"
	if beforeDeadline(deadline) != nil {
		return fail()
	}
	return receipt, nil
}

const growthFailure = "volume growth refused or incomplete; preserve intent and investigate"

// RunVolumeGrowth is `ctrldb-agent volume-growth inspect -`, `grow -` or
// `verify <sha256>`, with the same input, heartbeat and output rules as
// RunVolume.
func RunVolumeGrowth(args []string, input io.Reader, output io.Writer) int {
	if err := runVolumeGrowth(args, input, output); err != nil {
		_, _ = io.WriteString(os.Stderr, growthFailure+"\n")
		return 1
	}
	return 0
}

// validGrowthArgs accepts `inspect -`, `grow -` or `verify <sha256>`.
func validGrowthArgs(args []string) bool {
	if len(args) != 2 {
		return false
	}
	return ((args[0] == "grow" || args[0] == "inspect") && args[1] == "-") || (args[0] == "verify" && sha256Pattern.MatchString(args[1]))
}

func runVolumeGrowth(args []string, input io.Reader, output io.Writer) error {
	if !validGrowthArgs(args) {
		return errPrecondition
	}
	rearm, err := guard(growthFailure)
	if err != nil {
		return err
	}
	line, err := readRequestLine(input)
	if err != nil {
		return err
	}
	var g growthRequest
	if err := decodeCanonical(line, &g); err != nil {
		return err
	}
	current, deadline, err := validateGrowth(g)
	if err != nil {
		return err
	}
	rearm(deadline)
	go heartbeat(input, growthFailure, 5*time.Second, nil)
	if err := checkMetadata(current); err != nil {
		return err
	}
	var opened []int
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = unix.Close(opened[i])
		}
	}()
	for _, path := range []string{current.Stack, "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants"} {
		fd, err := openDirectory(path)
		if err != nil {
			return err
		}
		opened = append(opened, fd)
	}
	root, system, wants := opened[0], opened[1], opened[2]
	if st, err := fstat(root); err != nil || perm(st) != 0o700 {
		return errPrecondition
	}
	device, err := os.OpenFile("/dev/disk/by-id/google-"+current.DeviceName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = device.Close() }()
	fd := int(device.Fd())
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	mountFd, err := openDirectory(current.MountPoint)
	if err != nil {
		return err
	}
	opened = append(opened, mountFd)
	var result growthReceipt
	switch args[0] {
	case "inspect":
		result, err = inspect(g, current, deadline, root, system, wants, fd, mountFd)
	case "grow":
		result, err = grow(g, current, deadline, root, system, wants, fd, mountFd)
	default:
		result, err = verifyGrowth(g, current, deadline, root, system, wants, fd, mountFd, args[1])
	}
	if err != nil {
		return err
	}
	if err := beforeDeadline(deadline); err != nil {
		return err
	}
	_, err = output.Write(append(encode(result), '\n'))
	return err
}
