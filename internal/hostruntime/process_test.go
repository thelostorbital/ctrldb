// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

func processFixture(t *testing.T) (*Process, string) {
	t.Helper()
	root := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fields := append([]string{"S", "1"}, strings.Fields(strings.Repeat("0 ", 17))...)
	fields = append(fields, "123")
	fields = append(fields, strings.Fields(strings.Repeat("0 ", 30))...)
	write("stat", "42 (dockerd) "+strings.Join(fields, " ")+"\n")
	write("status", "Name:\tdockerd\nPid:\t42\nTgid:\t42\nPPid:\t1\nTracerPid:\t0\nUid:\t0 0 0 0\nGid:\t0 0 0 0\nNSpid:\t42\nNStgid:\t42\n")
	write("cmdline", "/usr/bin/dockerd\x00--config-file=/example/engine/daemon.json\x00--containerd-plugins-namespace=ctrldb-example-plugins\x00")
	write("cgroup", "0::/system.slice/ctrldb-example-engine.service\n")
	for _, dir := range []string{"ns", "init", "self"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"pid", "mnt", "net", "user", "cgroup"} {
		write("ns/"+name, "namespace")
		for _, dir := range []string{"init", "self"} {
			if err := os.Link(filepath.Join(root, "ns", name), filepath.Join(root, dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("exe", "catalog binary bytes")
	if err := os.Chmod(filepath.Join(root, "exe"), 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(root, "exe"))
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("catalog binary bytes"))
	p := &Process{&processState{directory: directory, anchor: root, initNS: filepath.Join(root, "init"), selfNS: filepath.Join(root, "self"), expected: executable{Path: "/usr/bin/dockerd", Size: info.Size(), SHA256: hex.EncodeToString(sum[:])}, identity: info, pid: 42, args: []string{"/usr/bin/dockerd", "--config-file=/example/engine/daemon.json", "--containerd-plugins-namespace=ctrldb-example-plugins"}, cgroup: "/system.slice/ctrldb-example-engine.service", uid: uint32(os.Getuid()), gid: uint32(os.Getgid())}}
	t.Cleanup(p.Close)
	return p, root
}

// Each drift is refused whether or not the earlier executable hash may be reused.
func TestProcessObservationRejectsDrift(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		for _, fault := range []string{"", "start", "arguments", "plugin namespace", "missing plugin flag", "cgroup", "credentials", "tracer", "duplicate status", "executable bytes", "executable replacement", "permissions", "namespace", "exit", "cancel", "close", "oversized", "truncated stat"} {
			t.Run(fault+map[bool]string{true: " after reuse"}[reuse], func(t *testing.T) {
				p, root := processFixture(t)
				if reuse {
					settleHashes(t)
				}
				if err := p.Revalidate(context.Background()); err != nil {
					t.Fatal(err)
				}
				if reused := p.state.stamp != (hostfs.Status{}); reused != reuse {
					t.Fatal("hash reuse", reused)
				}
				processDrift(t, p, root, fault)
			})
		}
	}
}
func processDrift(t *testing.T, p *Process, root string, fault string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	replace := func(name, old, next string) {
		t.Helper()
		f := filepath.Join(root, name)
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), old) {
			t.Fatal("missing fixture fragment")
		}
		if err := os.WriteFile(f, []byte(strings.Replace(string(data), old, next, 1)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	switch fault {
	case "oversized":
		replace("cmdline", "dockerd", strings.Repeat("x", 65537))
	case "truncated stat":
		replace("stat", "123 "+strings.Repeat("0 ", 29)+"0", "123")
	case "start":
		replace("stat", "123", "124")
	case "arguments":
		replace("cmdline", "daemon.json", "foreign.json")
	case "plugin namespace":
		replace("cmdline", "ctrldb-example-plugins", "plugins.moby")
	case "missing plugin flag":
		replace("cmdline", "--containerd-plugins-namespace=ctrldb-example-plugins\x00", "")
	case "cgroup":
		replace("cgroup", "example", "foreign")
	case "credentials":
		replace("status", "Uid:\t0 0 0 0", "Uid:\t0 1 0 0")
	case "tracer":
		replace("status", "TracerPid:\t0", "TracerPid:\t9")
	case "duplicate status":
		replace("status", "Pid:\t42\n", "Pid:\t42\nPid:\t42\n")
	case "executable bytes":
		replace("exe", "catalog", "changed")
	case "executable replacement":
		f := filepath.Join(root, "exe")
		if err := os.Rename(f, f+".original"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("catalog binary bytes"), 0755); err != nil {
			t.Fatal(err)
		}
	case "permissions":
		if err := os.Chmod(filepath.Join(root, "exe"), 0777); err != nil {
			t.Fatal(err)
		}
	case "namespace":
		f := filepath.Join(root, "ns/net")
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("replacement"), 0600); err != nil {
			t.Fatal(err)
		}
	case "exit":
		if err := os.Remove(filepath.Join(root, "stat")); err != nil {
			t.Fatal(err)
		}
	case "cancel":
		cancel()
	case "close":
		p.Close()
	}
	err := p.Revalidate(ctx)
	if (err == nil) != (fault == "") {
		t.Fatal("incorrect process observation outcome", fault, err)
	}
}
func TestProcessRejectsIncompleteOrMalformedIdentity(t *testing.T) {
	for _, stat := range []string{"", "42 (dockerd) S 1\n", "42 (dockerd) Z 1 " + strings.Repeat("0 ", 17) + "123\n", "42 (dockerd) S 1 " + strings.Repeat("0 ", 17) + "0123\n"} {
		if _, err := processStart([]byte(stat), 42, "dockerd"); err == nil {
			t.Fatal("malformed identity accepted")
		}
	}
	if processStatus([]byte("Pid: 42\n"), 42) {
		t.Fatal("incomplete credentials accepted")
	}
	var p *Process
	if p.Revalidate(context.Background()) == nil {
		t.Fatal("nil process accepted")
	}
	p.Close()
}

func TestProcessArgumentsBoundEachDaemonArgument(t *testing.T) {
	base := []string{"/usr/bin/dockerd", "--config-file=/example/engine/daemon.json", "--containerd-plugins-namespace=ctrldb-example-plugins"}
	if !validProcessArguments(base[0], base) || !validProcessArguments("/usr/bin/containerd", []string{"/usr/bin/containerd", "--config=/example/containerd.toml"}) {
		t.Fatal("supported daemon arguments refused")
	}
	for _, args := range [][]string{nil, base[:2], append(append([]string{}, base...), "extra")} {
		if validProcessArguments(base[0], args) {
			t.Fatal("wrong argument count accepted")
		}
	}
	for _, bad := range []string{"", "bad\x00arg", "bad\narg", "bad\rarg", strings.Repeat("x", 4097)} {
		args := append([]string{}, base...)
		args[2] = bad
		if validProcessArguments(base[0], args) {
			t.Fatal("unbounded or malformed namespace argument accepted")
		}
	}
}
