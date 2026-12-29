// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

// Process is a read-only observation of an original proc directory. It cannot
// signal, adopt, restart or authorize work on a process. Close releases only
// the local observation descriptor.
// https://docs.kernel.org/filesystems/proc.html documents descriptor behavior
// after process exit/PID reuse. No subsequent read resolves the numeric PID.
type Process struct{ state *processState }
type processState struct {
	mu             sync.Mutex
	directory      *os.File
	anchor         string
	initNS, selfNS string
	expected       executable
	identity       os.FileInfo
	pid            uint32
	args           []string
	cgroup         string
	start          uint64
	uid, gid       uint32
	stamp          hostfs.Status // see stampAfterHash; zero rehashes
	closed         bool
}

// ObserveProcess binds a daemon to an executable from this verified runtime
// installation. Arguments and cgroup must come from the verified service, not
// untrusted process output. Only the supported native root host may observe.
func (i *Installation) ObserveProcess(ctx context.Context, pid uint32, binary string, args []string, cgroup string) (*Process, error) {
	if ctx == nil || ctx.Err() != nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || pid <= 1 || pid > 0x7fffffff || !validProcessArguments(binary, args) || !strings.HasPrefix(cgroup, "/system.slice/") || filepath.Clean(cgroup) != cgroup || strings.ContainsAny(cgroup, "\x00\r\n") || strings.Contains(strings.TrimPrefix(cgroup, "/system.slice/"), "/") || i.Revalidate(ctx) != nil {
		return nil, errRuntime
	}
	s := i.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errRuntime
	}
	var expected executable
	var identity os.FileInfo
	for index, file := range s.files {
		if file.Path == binary {
			expected = file
			identity = s.identities[index]
		}
	}
	if identity == nil || (binary != "/usr/bin/dockerd" && binary != "/usr/bin/containerd") {
		return nil, errRuntime
	}
	directory, err := os.Open("/proc/" + strconv.FormatUint(uint64(pid), 10))
	if err != nil {
		return nil, errRuntime
	}
	info, err := directory.Stat()
	uid, gid, ownerErr := hostfs.Owner(directory)
	if err != nil || ownerErr != nil || uid != 0 || gid != 0 || !info.IsDir() {
		_ = directory.Close()
		return nil, errRuntime
	}
	// Resolve the held directory via procfs, including the kernel's magic exe
	// link. os.Root intentionally refuses that link because it leaves the root.
	anchor := "/proc/self/fd/" + strconv.FormatUint(uint64(directory.Fd()), 10)
	p := &Process{&processState{directory: directory, anchor: anchor, initNS: "/proc/1/ns", selfNS: "/proc/self/ns", expected: expected, identity: identity, pid: pid, args: append([]string(nil), args...), cgroup: cgroup, uid: 0, gid: 0}}
	if p.Revalidate(ctx) != nil {
		p.Close()
		return nil, errRuntime
	}
	return p, nil
}

// These arguments must still match the sealed systemd definition and live
// cmdline exactly. Bound every argument before retaining caller-owned input.
func validProcessArguments(binary string, args []string) bool {
	count := 2
	if binary == "/usr/bin/dockerd" {
		count = 3
	} else if binary != "/usr/bin/containerd" {
		return false
	}
	if len(args) != count || args[0] != binary {
		return false
	}
	for _, arg := range args {
		if len(arg) == 0 || len(arg) > 4096 || strings.ContainsAny(arg, "\x00\r\n") {
			return false
		}
	}
	return true
}

func (p *Process) Close() {
	if p == nil || p.state == nil {
		return
	}
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		_ = s.directory.Close()
	}
}
func (p *Process) Revalidate(ctx context.Context) error {
	if p == nil || p.state == nil || ctx == nil || ctx.Err() != nil {
		return errRuntime
	}
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errRuntime
	}
	// The anchor contains an fd number; keep its owning File live through all reads.
	defer runtime.KeepAlive(s.directory)
	start, err := s.observe(ctx)
	if err != nil || (s.start != 0 && s.start != start) || s.verifyExecutable(ctx) != nil {
		return errRuntime
	}
	again, err := s.observe(ctx)
	if err != nil || again != start || s.verifyExecutable(ctx) != nil || ctx.Err() != nil {
		return errRuntime
	}
	s.start = start
	return nil
}
func (s *processState) read(ctx context.Context, name string) ([]byte, error) {
	f, err := os.Open(filepath.Join(s.anchor, name))
	if err != nil {
		return nil, errRuntime
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(&contextReader{ctx, f}, 65537))
	if err != nil || len(data) > 65536 || ctx.Err() != nil {
		return nil, errRuntime
	}
	return data, nil
}
func (s *processState) observe(ctx context.Context) (uint64, error) {
	stat, err := s.read(ctx, "stat")
	if err != nil {
		return 0, errRuntime
	}
	start, err := processStart(stat, s.pid, filepath.Base(s.expected.Path))
	if err != nil {
		return 0, errRuntime
	}
	status, err := s.read(ctx, "status")
	if err != nil || !processStatus(status, s.pid) {
		return 0, errRuntime
	}
	cmdline, err := s.read(ctx, "cmdline")
	if err != nil || string(cmdline) != strings.Join(s.args, "\x00")+"\x00" {
		return 0, errRuntime
	}
	cgroup, err := s.read(ctx, "cgroup")
	if err != nil || string(cgroup) != "0::"+s.cgroup+"\n" {
		return 0, errRuntime
	}
	for _, name := range []string{"pid", "mnt", "net", "user", "cgroup"} {
		processNS, err := os.Stat(filepath.Join(s.anchor, "ns", name))
		initNS, initErr := os.Stat(filepath.Join(s.initNS, name))
		selfNS, selfErr := os.Stat(filepath.Join(s.selfNS, name))
		if err != nil || initErr != nil || selfErr != nil || !os.SameFile(processNS, initNS) || !os.SameFile(processNS, selfNS) {
			return 0, errRuntime
		}
	}
	return start, nil
}
func (s *processState) verifyExecutable(ctx context.Context) error {
	f, err := os.Open(filepath.Join(s.anchor, "exe"))
	if err != nil {
		return errRuntime
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	uid, gid, ownerErr := hostfs.Owner(f)
	before, beforeErr := hostfs.Observe(f)
	if err != nil || ownerErr != nil || beforeErr != nil || uid != s.uid || gid != s.gid || !info.Mode().IsRegular() || info.Mode() != 0755 || info.Size() != s.expected.Size || !os.SameFile(info, s.identity) {
		return errRuntime
	}
	stamp := s.stamp
	s.stamp = hostfs.Status{}
	reused := stamp != (hostfs.Status{}) && stamp == before
	started := time.Now()
	n, digest := s.expected.Size, s.expected.SHA256
	if !reused {
		h := sha256.New()
		n, err = io.Copy(h, io.LimitReader(&contextReader{ctx, f}, s.expected.Size+1))
		digest = hex.EncodeToString(h.Sum(nil))
	}
	after, statErr := f.Stat()
	afterUID, afterGID, afterErr := hostfs.Owner(f)
	status, statusErr := hostfs.Observe(f)
	if err != nil || statErr != nil || afterErr != nil || statusErr != nil || status != before || n != s.expected.Size || digest != s.expected.SHA256 || !os.SameFile(info, after) || after.Mode() != info.Mode() || after.Size() != info.Size() || afterUID != uid || afterGID != gid || ctx.Err() != nil {
		return errRuntime
	}
	if !reused {
		stamp = stampAfterHash(before, status, started)
	}
	s.stamp = stamp
	return nil
}
func processStart(data []byte, pid uint32, name string) (uint64, error) {
	prefix := strconv.FormatUint(uint64(pid), 10) + " (" + name + ") "
	if !strings.HasPrefix(string(data), prefix) || !strings.HasSuffix(string(data), "\n") {
		return 0, errRuntime
	}
	body := strings.TrimSuffix(strings.TrimPrefix(string(data), prefix), "\n")
	if strings.ContainsAny(body, "\x00\r\n") {
		return 0, errRuntime
	}
	fields := strings.Fields(body)
	// Field3=state, field4=PPid, field22=starttime (clock ticks since boot).
	// The supported kernel exposes 52 stat fields; reject truncated or extended records.
	if len(fields) != 50 || (fields[0] != "R" && fields[0] != "S" && fields[0] != "D") || fields[1] != "1" {
		return 0, errRuntime
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 || strconv.FormatUint(start, 10) != fields[19] {
		return 0, errRuntime
	}
	return start, nil
}
func processStatus(data []byte, pid uint32) bool {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return false
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			return false
		}
		if _, exists := values[key]; exists {
			return false
		}
		values[key] = strings.Join(strings.Fields(value), " ")
	}
	id := strconv.FormatUint(uint64(pid), 10)
	for key, want := range map[string]string{"Pid": id, "Tgid": id, "PPid": "1", "TracerPid": "0", "Uid": "0 0 0 0", "Gid": "0 0 0 0", "NSpid": id, "NStgid": id} {
		if values[key] != want {
			return false
		}
	}
	return true
}
