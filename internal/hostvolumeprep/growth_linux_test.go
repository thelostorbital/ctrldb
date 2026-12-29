// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostvolumeprep

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Synthetic kernel and file evidence only; no real filesystem is grown.

func testGrowth() growthRequest {
	now := time.Now().UTC()
	original := testRequest()
	original.ExpiresAt = now.Add(-time.Hour).Format(expiryLayout)
	_, body := unit(original)
	receipt := preparedReceipt{"HostVolumePreparedV1", digest(encode(original)), digest(body), original.FilesystemUUID, "8:16", "100"}
	return growthRequest{Schema: "HostVolumeGrowthRequestV1", OperationID: "op-fedcba9876543210", OriginalRequest: original,
		OriginalReceipt: receipt, OldSizeBytes: 20 << 30, NewSizeBytes: 40 << 30, ExpiresAt: now.Add(time.Minute).Format(expiryLayout)}
}

func geometryBytes(blocks uint64) []byte {
	raw := make([]byte, 256)
	agblocks := uint64(5*(1<<30)) / 4096
	for i, value := range []uint32{4096, 1, uint32(agblocks), uint32((blocks + agblocks - 1) / agblocks), 16384, 512, 512, 25} {
		binary.LittleEndian.PutUint32(raw[i*4:], value)
	}
	for i, value := range []uint64{blocks, 0, 0, 1024} {
		binary.LittleEndian.PutUint64(raw[32+i*8:], value)
	}
	uuid, _ := hex.DecodeString("123456781234456789ab123456789abc")
	copy(raw[64:], uuid)
	binary.LittleEndian.PutUint32(raw[88:], 5)
	return raw
}

// guest is a synthetic VM: records, mounts and an XFS kernel.
type guest struct {
	t                       *testing.T
	value                   growthRequest
	fault                   string
	data                    []byte
	files                   map[string][]byte
	mutations, reads, mount int
	wantOldSize             bool
}

func newGuest(t *testing.T, value growthRequest, fault string) *guest {
	original := ".volume-" + value.OriginalRequest.OperationID
	return &guest{t: t, value: value, fault: fault, data: geometryBytes(20 * (1 << 30) / 4096), files: map[string][]byte{
		original + ".intent.json": encode(value.OriginalRequest),
		original + ".result.json": encode(value.OriginalReceipt),
	}}
}

func (g *guest) install() {
	restore(g.t)
	readFile = func(_ int, name string, _ int, _ uint32) ([]byte, error) {
		data, ok := g.files[name]
		if !ok {
			return nil, errors.New("missing")
		}
		return data, nil
	}
	absent = func(_ int, name string) error {
		if _, ok := g.files[name]; ok {
			return errors.New("existing volume state")
		}
		return nil
	}
	createFile = func(_ int, name string, data []byte, _ uint32) error {
		if _, ok := g.files[name]; ok {
			return errors.New("existing volume state")
		}
		if g.fault == "intent-failure" || (g.fault == "result-failure" && strings.HasSuffix(name, ".result.json")) {
			return errors.New("synthetic fsync failure")
		}
		g.files[name] = data
		return nil
	}
	mounted = func(_, _ int, current request, _, _ int, _ time.Time) (identity, error) {
		if g.wantOldSize && current.SizeBytes != g.value.OldSizeBytes {
			g.t.Fatal("inspection used the new size", current.SizeBytes)
		}
		g.mount++
		if g.fault == "mount-drift" && g.mount > 1 {
			return identity{"8:32", "124"}, nil
		}
		return identity{"8:16", "123"}, nil
	}
	xfsGeometry = func(fd int) ([]byte, error) {
		if fd != 5 {
			g.t.Fatal("geometry read from another descriptor", fd)
		}
		g.reads++
		if g.fault == "geometry-drift" && g.reads == 2 {
			binary.LittleEndian.PutUint32(g.data[28:], 30)
		}
		return bytes.Clone(g.data), nil
	}
	xfsGrowData = func(fd int, argument []byte) error {
		if fd != 5 {
			g.t.Fatal("growth through another descriptor", fd)
		}
		g.mutations++
		want := make([]byte, 16)
		binary.LittleEndian.PutUint64(want, uint64(g.value.NewSizeBytes)/4096)
		binary.LittleEndian.PutUint32(want[8:], 25)
		if !bytes.Equal(argument, want) {
			g.t.Fatal("wrong growth argument", argument)
		}
		if _, ok := g.files[growthPrefix(g.value)+".intent.json"]; !ok {
			g.t.Fatal("growth dispatched before intent")
		}
		if g.fault != "no-growth" {
			g.data = geometryBytes(uint64(g.value.NewSizeBytes) / 4096)
		}
		if g.fault == "interrupted" {
			return errors.New("synthetic uncertain kernel outcome")
		}
		return nil
	}
}

func TestInspectionChecksOldGeometryWithoutWrites(t *testing.T) {
	for _, fault := range []string{"none", "original", "geometry", "rounding", "geometry-drift", "mount-drift", "expired", "intent-collision", "result-collision"} {
		t.Run(fault, func(t *testing.T) {
			value := testGrowth()
			current, deadline, err := validateGrowth(value)
			if err != nil {
				t.Fatal(err)
			}
			g := newGuest(t, value, fault)
			g.install()
			g.wantOldSize = true
			switch fault {
			case "original":
				g.files[".volume-"+value.OriginalRequest.OperationID+".result.json"] = []byte("{}")
			case "geometry":
				g.data = geometryBytes(uint64(value.NewSizeBytes) / 4096)
			case "rounding":
				binary.LittleEndian.PutUint32(g.data[8:], 3495248)
				binary.LittleEndian.PutUint32(g.data[12:], 2)
			case "expired":
				deadline = time.Now().Add(-time.Second)
			case "intent-collision":
				g.files[growthPrefix(value)+".intent.json"] = []byte("{}")
			case "result-collision":
				g.files[growthPrefix(value)+".result.json"] = []byte("{}")
			}
			before := maps.Clone(g.files)
			createFile = func(int, string, []byte, uint32) error { t.Fatal("inspection wrote a file"); return nil }
			result, err := inspect(value, current, deadline, 1, 2, 3, 4, 5)
			if fault == "none" {
				if err != nil || result.Schema != "HostVolumeGrowthInspectedV1" || result.DataBlocks*result.BlockSize != value.OldSizeBytes ||
					result.RequestSHA256 != digest(encode(value)) || g.reads != 2 {
					t.Fatal("inspection failed", result, err, g.reads)
				}
			} else if err == nil {
				t.Fatal("inspection accepted", fault)
			}
			if g.mutations != 0 || !maps.EqualFunc(g.files, before, bytes.Equal) {
				t.Fatal("inspection changed state")
			}
		})
	}
}

func TestHistoricalEvidenceDoesNotRenewOriginalPermission(t *testing.T) {
	value := testGrowth()
	current, deadline, err := validateGrowth(value)
	if err != nil || current.SizeBytes != 40<<30 || !deadline.After(time.Now()) {
		t.Fatal("valid growth rejected", err)
	}
	for name, change := range map[string]func(*growthRequest){
		"same operation":   func(g *growthRequest) { g.OperationID = g.OriginalRequest.OperationID },
		"old below":        func(g *growthRequest) { g.OldSizeBytes = 19 << 30 },
		"not larger":       func(g *growthRequest) { g.NewSizeBytes = 20 << 30 },
		"too large":        func(g *growthRequest) { g.NewSizeBytes = 65537 << 30 },
		"unaligned":        func(g *growthRequest) { g.NewSizeBytes = (40 << 30) + 1 },
		"expired":          func(g *growthRequest) { g.ExpiresAt = "2000-01-01T00:00:00Z" },
		"original disk":    func(g *growthRequest) { g.OriginalRequest.DiskID = "0" },
		"renewed original": func(g *growthRequest) { g.OriginalRequest.ExpiresAt = g.ExpiresAt },
		"receipt digest":   func(g *growthRequest) { g.OriginalReceipt.RequestSHA256 = strings.Repeat("f", 64) },
		"receipt device":   func(g *growthRequest) { g.OriginalReceipt.Device = "sdb" },
		"schema":           func(g *growthRequest) { g.Schema = "HostVolumeGrowthRequestV2" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := testGrowth()
			change(&changed)
			if _, _, err := validateGrowth(changed); err == nil {
				t.Fatal("growth permission renewed")
			}
		})
	}
	raw := encode(value)
	var decoded growthRequest
	if decodeCanonical(raw, &decoded) != nil || decoded != value {
		t.Fatal("canonical growth request rejected")
	}
	for name, changed := range map[string][]byte{
		"boolean size":  bytes.Replace(raw, []byte(`"newSizeBytes":42949672960`), []byte(`"newSizeBytes":true`), 1),
		"receipt extra": bytes.Replace(raw, []byte(`"mountId":"100"}`), []byte(`"mountId":"100","extra":true}`), 1),
	} {
		if decodeCanonical(changed, &decoded) == nil {
			t.Fatal("non-canonical growth request accepted", name)
		}
	}
}

func TestGeometryReadsKernelABIAndRejectsUnhealthyOrForeignFilesystem(t *testing.T) {
	restore(t)
	uuid := testGrowth().OriginalRequest.FilesystemUUID
	xfsGeometry = func(int) ([]byte, error) { return geometryBytes(20 * (1 << 30) / 4096), nil }
	if got, err := readGeometry(5, uuid); err != nil || got.DataBlocks*got.BlockSize != 20<<30 || got.InodePercent != 25 {
		t.Fatal("valid geometry rejected", got, err)
	}
	for _, change := range []struct {
		offset, size int
		value        uint64
	}{{0, 4, 1024}, {32, 8, 0}, {40, 8, 1}, {56, 8, 0}, {64, 4, 0}, {88, 4, 4}, {112, 4, 1}, {120, 8, 1}, {28, 4, 101}, {12, 4, 1}} {
		raw := geometryBytes(20 * (1 << 30) / 4096)
		if change.size == 4 {
			binary.LittleEndian.PutUint32(raw[change.offset:], uint32(change.value))
		} else {
			binary.LittleEndian.PutUint64(raw[change.offset:], change.value)
		}
		xfsGeometry = func(int) ([]byte, error) { return raw, nil }
		if _, err := readGeometry(5, uuid); err == nil {
			t.Fatal("unsafe geometry accepted at offset", change.offset)
		}
	}
	xfsGeometry = func(int) ([]byte, error) { return nil, unix.ENOTTY }
	if _, err := readGeometry(5, uuid); err == nil {
		t.Fatal("failed ioctl accepted")
	}
}

func TestPinnedMountDescriptorMustMatchCurrentDeviceAndMountID(t *testing.T) {
	current, deadline, err := validateGrowth(testGrowth())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "device", "mount-id", "permissions"} {
		t.Run(fault, func(t *testing.T) {
			restore(t)
			verifyMount = func(int, request, int, int, string, []byte, time.Time) (string, string, error) {
				return "8:16", "123", nil
			}
			fstat = func(fd int) (unix.Stat_t, error) {
				if fd == 4 {
					return unix.Stat_t{Rdev: 16}, nil
				}
				st := unix.Stat_t{Dev: 16, Mode: unix.S_IFDIR | 0o700}
				if fault == "device" {
					st.Dev = 32
				}
				if fault == "permissions" {
					st.Mode = unix.S_IFDIR | 0o755
				}
				return st, nil
			}
			small = func(string, int) ([]byte, error) {
				if fault == "mount-id" {
					return []byte("pos:\t0\nmnt_id:\t124\n"), nil
				}
				return []byte("pos:\t0\nmnt_id:\t123\n"), nil
			}
			id, err := mounted(4, 5, current, 2, 3, deadline)
			if fault == "none" {
				if err != nil || id != (identity{"8:16", "123"}) {
					t.Fatal("pinned mount rejected", id, err)
				}
			} else if err == nil {
				t.Fatal("drifted mount accepted")
			}
		})
	}
}

func TestGrowthAndIndependentVerificationNeverReplayMutation(t *testing.T) {
	value := testGrowth()
	current, deadline, err := validateGrowth(value)
	if err != nil {
		t.Fatal(err)
	}
	g := newGuest(t, value, "none")
	g.install()
	receipt, err := grow(value, current, deadline, 1, 2, 3, 4, 5)
	if err != nil || g.mutations != 1 || receipt.DataBlocks*receipt.BlockSize != 40<<30 || receipt.MountID != "123" {
		t.Fatal("growth failed", receipt, err)
	}
	expected := digest(encode(receipt))
	verified, err := verifyGrowth(value, current, deadline, 1, 2, 3, 4, 5, expected)
	if err != nil || verified.Schema != "HostVolumeGrowthVerifiedV1" {
		t.Fatal("verification failed", err)
	}
	if _, err := grow(value, current, deadline, 1, 2, 3, 4, 5); err == nil || g.mutations != 1 {
		t.Fatal("growth replayed")
	}
	if _, err := verifyGrowth(value, current, deadline, 1, 2, 3, 4, 5, strings.Repeat("f", 64)); err == nil {
		t.Fatal("foreign receipt verified")
	}
	g.data = geometryBytes(20 * (1 << 30) / 4096)
	if _, err := verifyGrowth(value, current, deadline, 1, 2, 3, 4, 5, expected); err == nil || g.mutations != 1 {
		t.Fatal("shrunk filesystem verified")
	}
}

func TestPartialFinalAllocationGroupIsSupported(t *testing.T) {
	value := testGrowth()
	value.NewSizeBytes = 41 << 30
	current, deadline, err := validateGrowth(value)
	if err != nil {
		t.Fatal(err)
	}
	g := newGuest(t, value, "none")
	g.install()
	receipt, err := grow(value, current, deadline, 1, 2, 3, 4, 5)
	if err != nil || receipt.DataBlocks*receipt.BlockSize != 41<<30 || g.mutations != 1 {
		t.Fatal("partial final allocation group refused", err)
	}
}

func TestPreconditionsAndPartialOutcomesPreserveIntentWithoutRetry(t *testing.T) {
	for _, fault := range []string{"original", "geometry", "rounding", "intent-failure", "geometry-drift", "mount-drift",
		"interrupted", "no-growth", "result-failure", "expired", "result-collision"} {
		t.Run(fault, func(t *testing.T) {
			value := testGrowth()
			current, deadline, err := validateGrowth(value)
			if err != nil {
				t.Fatal(err)
			}
			g := newGuest(t, value, fault)
			g.install()
			switch fault {
			case "original":
				g.files[".volume-"+value.OriginalRequest.OperationID+".result.json"] = []byte("{}")
			case "geometry":
				g.data = geometryBytes(10 * (1 << 30) / 4096)
			case "rounding":
				// The requested target would create a final AG of 16 blocks.
				binary.LittleEndian.PutUint32(g.data[8:], 3495248)
				binary.LittleEndian.PutUint32(g.data[12:], 2)
			case "expired":
				deadline = time.Now().Add(-time.Second)
			case "result-collision":
				g.files[growthPrefix(value)+".result.json"] = []byte("{}")
			}
			if _, err := grow(value, current, deadline, 1, 2, 3, 4, 5); err == nil {
				t.Fatal("growth completed")
			}
			attempted := fault == "interrupted" || fault == "no-growth" || fault == "result-failure"
			if g.mutations != map[bool]int{false: 0, true: 1}[attempted] {
				t.Fatal("unexpected dispatch count", g.mutations)
			}
			if attempted || fault == "geometry-drift" || fault == "mount-drift" {
				prefix := growthPrefix(value)
				if !bytes.Equal(g.files[prefix+".intent.json"], encode(value)) {
					t.Fatal("intent not preserved")
				}
				if _, ok := g.files[prefix+".result.json"]; ok {
					t.Fatal("result recorded for an incomplete growth")
				}
				if _, err := grow(value, current, deadline, 1, 2, 3, 4, 5); err == nil || g.mutations != map[bool]int{false: 0, true: 1}[attempted] {
					t.Fatal("incomplete growth retried")
				}
			}
		})
	}
}
