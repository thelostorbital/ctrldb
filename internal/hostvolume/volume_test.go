// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostvolume

import (
	"context"
	"encoding/hex"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

const mounted = "20 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n21 20 8:16 / /srv/example-data rw,relatime - ext4 /dev/sdb rw,errors=remount-ro\n"

func TestMountedDeviceRejectsFallbackAliasesAndNestedMounts(t *testing.T) {
	good, ok := dataMount(mounted, "/srv/example-data", "8:16")
	if !ok || good.id != "21" {
		t.Fatal("valid mounted device rejected")
	}
	for name, data := range map[string]string{
		"missing":               strings.Split(mounted, "21 ")[0],
		"wrong device":          strings.ReplaceAll(mounted, "8:16", "8:32"),
		"boot filesystem":       strings.ReplaceAll(mounted, "8:16", "8:1"),
		"read only mount":       strings.Replace(mounted, "/srv/example-data rw", "/srv/example-data ro", 1),
		"read only super":       strings.Replace(mounted, "/dev/sdb rw", "/dev/sdb ro", 1),
		"wrong filesystem":      strings.Replace(mounted, "ext4 /dev/sdb", "xfs /dev/sdb", 1),
		"subdirectory bind":     strings.Replace(mounted, "8:16 / /srv", "8:16 /subdir /srv", 1),
		"duplicate target":      mounted + "22 20 8:32 / /srv/example-data rw - ext4 /dev/sdc rw\n",
		"duplicate mount id":    mounted + "21 20 8:32 / /other rw - ext4 /dev/sdc rw\n",
		"alias":                 mounted + "22 20 8:16 / /other rw - ext4 /dev/sdb rw\n",
		"child mount":           mounted + "22 21 0:42 / /srv/example-data/mongod rw - tmpfs tmpfs rw\n",
		"contradictory options": strings.Replace(mounted, "/srv/example-data rw", "/srv/example-data rw,ro", 1),
		"duplicate options":     strings.Replace(mounted, "/srv/example-data rw", "/srv/example-data rw,rw", 1),
		"missing separator":     strings.ReplaceAll(mounted, " - ", " "),
		"leading zero id":       strings.Replace(mounted, "21 20", "021 20", 1),
		"truncated":             strings.TrimSuffix(mounted, "\n"),
		"oversize":              strings.Repeat(mounted, 30000),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := dataMount(data, "/srv/example-data", "8:16"); ok {
				t.Fatal("unsafe mount admitted")
			}
		})
	}
	// Other unrelated device mounts and documented optional propagation fields
	// do not turn a valid dedicated data mount into a false conflict.
	data := strings.Replace(mounted, "rw,relatime - ext4 /dev/sdb", "rw,relatime shared:7 - ext4 /dev/sdb", 1)
	if _, ok := dataMount(data+"22 20 0:42 / /unrelated rw - tmpfs tmpfs rw\n", "/srv/example-data", "8:16"); !ok {
		t.Fatal("unrelated mount rejected")
	}
}
func TestDescriptorMountIdentity(t *testing.T) {
	if id, ok := descriptorMount("pos:\t0\nflags:\t0100000\nmnt_id:\t21\nino:\t2\n"); !ok || id != "21" {
		t.Fatal("descriptor identity rejected")
	}
	for _, data := range []string{"", "pos: 0\n", "mnt_id: 0\n", "mnt_id: 021\n", "mnt_id: 21\nmnt_id: 21\n", "mnt_id: -1\n", "mnt_id: 18446744073709551616\n"} {
		if _, ok := descriptorMount(data); ok {
			t.Fatal("ambiguous descriptor mount accepted")
		}
	}
}
func TestLinuxDeviceNumbers(t *testing.T) {
	for _, test := range []struct {
		encoded uint64
		want    string
	}{{0, "0:0"}, {0x801, "8:1"}, {0x810, "8:16"}, {0x103, "1:3"}, {0x123456789abcdef0, "305421534:1737075696"}} {
		if got := linuxDevice(test.encoded); got != test.want {
			t.Fatalf("device %x: got %s want %s", test.encoded, got, test.want)
		}
	}
}
func TestSuperblockUUIDMustMatchApprovedValue(t *testing.T) {
	const uuid = "12345678-1234-4567-89ab-123456789abc"
	block := make([]byte, 1024)
	block[0x38] = 0x53
	block[0x39] = 0xef
	bytes, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	copy(block[0x68:], bytes)
	if !matchesSuperblock(block, uuid) {
		t.Fatal("approved ext4 identity rejected")
	}
	for _, wrong := range []string{"", strings.ToUpper(uuid), "00000000-0000-0000-0000-000000000000", "12345678-1234-4567-89ab-123456789abd"} {
		if matchesSuperblock(block, wrong) {
			t.Fatal("wrong UUID accepted")
		}
	}
	if matchesSuperblock(block[:1023], uuid) {
		t.Fatal("truncated block accepted")
	}
	block[0x38] = 0
	if matchesSuperblock(block, uuid) {
		t.Fatal("wrong filesystem magic accepted")
	}
}
func TestVolumeRefusesUnsupportedNativeHost(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("supported native host")
	}
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	if volume, err := Inspect(context.Background(), layout, "example-data", "12345678-1234-4567-89ab-123456789abc"); err == nil || volume != nil {
		t.Fatal("unsupported host admitted")
	}
}
func TestEmptyVolumeCannotAuthorize(t *testing.T) {
	for _, v := range []*Volume{nil, {}, {state: &volume{closed: true}}} {
		if v.Revalidate(context.Background()) == nil || v.Receipt() != (Receipt{}) {
			t.Fatal("empty volume admitted")
		}
		v.Close()
	}
}

func TestDirectoryBindingRejectsMissingObservation(t *testing.T) {
	directory, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = directory.Close() }()
	for _, volume := range []*Volume{nil, {}, {state: &volume{}}, {state: &volume{closed: true}}} {
		if volume.VerifyDirectory(context.Background(), directory) == nil {
			t.Fatal("unobserved directory accepted")
		}
	}
}
