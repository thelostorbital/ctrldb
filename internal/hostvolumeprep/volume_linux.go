// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Package hostvolumeprep creates one approved XFS data volume, grows it once, or
// independently verifies either result, as root on the database VM. It replaces
// the former embedded Python programs with the same checks and the same
// receipts. The controller must retain original VM/disk creation custody; guest
// device names and UUIDs alone cannot establish it. Intent is create-only: no
// failure path retries, repairs, unmounts, removes records or reformats.
package hostvolumeprep

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var errPrecondition = errors.New("volume precondition")

func require(ok bool) error {
	if !ok {
		return errPrecondition
	}
	return nil
}

// request is the controller's HostVolumeRequestV1. Field order is the wire
// order; canonical re-encoding must reproduce the received bytes exactly.
type request struct {
	Schema         string `json:"schema"`
	OperationID    string `json:"operationId"`
	Project        string `json:"project"`
	Zone           string `json:"zone"`
	InstanceID     string `json:"instanceId"`
	DiskID         string `json:"diskId"`
	DeviceName     string `json:"deviceName"`
	SizeBytes      int64  `json:"sizeBytes"`
	Stack          string `json:"stack"`
	MountPoint     string `json:"mountPoint"`
	FilesystemUUID string `json:"filesystemUUID"`
	ExpiresAt      string `json:"expiresAt"`
}

type preparedReceipt struct {
	Schema         string `json:"schema"`
	RequestSHA256  string `json:"requestSHA256"`
	UnitSHA256     string `json:"unitSHA256"`
	FilesystemUUID string `json:"filesystemUUID"`
	Device         string `json:"device"`
	MountID        string `json:"mountId"`
}

func encode(value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err) // fixed struct types only
	}
	return raw
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// decodeCanonical accepts only the exact canonical encoding of value's type:
// no unknown, duplicate or reordered keys and no extra whitespace.
func decodeCanonical(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.More() {
		return errPrecondition
	}
	return require(bytes.Equal(encode(value), data))
}

var (
	operationPattern = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
	requestPatterns  = []struct {
		get     func(request) string
		pattern *regexp.Regexp
	}{
		{func(r request) string { return r.OperationID }, operationPattern},
		{func(r request) string { return r.Project }, regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)},
		{func(r request) string { return r.Zone }, regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]$`)},
		{func(r request) string { return r.InstanceID }, regexp.MustCompile(`^[1-9][0-9]{0,19}$`)},
		{func(r request) string { return r.DiskID }, regexp.MustCompile(`^[1-9][0-9]{0,19}$`)},
		{func(r request) string { return r.DeviceName }, regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)},
		{func(r request) string { return r.Stack }, regexp.MustCompile(`^/opt/ctrldb(?:-[a-z0-9][a-z0-9-]{0,39})?$`)},
		{func(r request) string { return r.MountPoint }, regexp.MustCompile(`^/(?:srv|mnt|var/lib)/[a-z][a-z0-9-]{0,62}$`)},
		{func(r request) string { return r.FilesystemUUID }, regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)},
		{func(r request) string { return r.ExpiresAt }, regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)},
	}
	devicePattern  = regexp.MustCompile(`^(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)$`)
	mountIDPattern = regexp.MustCompile(`^[1-9][0-9]*$`)
	sha256Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fdinfoMountID  = regexp.MustCompile(`(?m)^mnt_id:\s*([0-9]+)$`)
	fstabOctal     = regexp.MustCompile(`\\([0-7]{3})`)
)

const expiryLayout = "2006-01-02T15:04:05Z"

// now is replaceable only by tests in this package.
var now = time.Now

func validate(r request) (time.Time, error) {
	if r.Schema != "HostVolumeRequestV1" {
		return time.Time{}, errPrecondition
	}
	for _, field := range requestPatterns {
		if !field.pattern.MatchString(field.get(r)) {
			return time.Time{}, errPrecondition
		}
	}
	for _, id := range []string{r.InstanceID, r.DiskID} {
		if _, err := strconv.ParseUint(id, 10, 64); err != nil {
			return time.Time{}, errPrecondition
		}
	}
	if r.FilesystemUUID == "00000000-0000-0000-0000-000000000000" || r.SizeBytes < 1<<30 || r.SizeBytes > 65536<<30 || r.SizeBytes%(1<<30) != 0 {
		return time.Time{}, errPrecondition
	}
	deadline, err := time.Parse(expiryLayout, r.ExpiresAt)
	if err != nil || deadline.Format(expiryLayout) != r.ExpiresAt {
		return time.Time{}, errPrecondition
	}
	remaining := deadline.Sub(now())
	if remaining <= 0 || remaining > 300*time.Second {
		return time.Time{}, errPrecondition
	}
	return deadline, nil
}

func beforeDeadline(deadline time.Time) error { return require(now().Before(deadline)) }

// metadata reads one instance metadata value without proxies or redirects.
var metadata = func(name string) (string, error) {
	client := &http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("metadata redirect") },
	}
	req, err := http.NewRequest(http.MethodGet, "http://169.254.169.254/computeMetadata/v1/"+name, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Metadata-Flavor") != "Google" {
		return "", errPrecondition
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if err != nil || len(data) > 1024 || !ascii(data) {
		return "", errPrecondition
	}
	return string(data), nil
}

func ascii(data []byte) bool {
	for _, b := range data {
		if b >= 0x80 {
			return false
		}
	}
	return true
}

func checkMetadata(r request) error {
	project, err := metadata("project/project-id")
	if err != nil || project != r.Project {
		return errPrecondition
	}
	instance, err := metadata("instance/id")
	if err != nil || instance != r.InstanceID {
		return errPrecondition
	}
	zone, err := metadata("instance/zone")
	if err != nil {
		return errPrecondition
	}
	return require(regexp.MustCompile(`^projects/[1-9][0-9]*/zones/` + regexp.QuoteMeta(r.Zone) + `$`).MatchString(zone))
}

// Host observations, replaceable only by tests in this package.
var (
	fstat = func(fd int) (unix.Stat_t, error) {
		var st unix.Stat_t
		return st, unix.Fstat(fd, &st)
	}
	statPath = func(path string) (unix.Stat_t, error) {
		var st unix.Stat_t
		return st, unix.Stat(path, &st)
	}
	evalSymlinks = filepath.EvalSymlinks
	pathExists   = func(path string) bool { _, err := os.Lstat(path); return err == nil }
	readDir      = func(path string) (int, []string, error) {
		entries, err := os.ReadDir(path)
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return len(entries), names, err
	}
	closeFd = unix.Close
)

func perm(st unix.Stat_t) uint32 { return st.Mode & 0o7777 }

// openDirectory walks every component without following symlinks; each must be
// a root-owned directory that group and others cannot write and without
// set-id or sticky bits.
var openDirectory = func(path string) (int, error) {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(fd)
			return -1, errPrecondition
		}
		child, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = child
		st, err := fstat(fd)
		if err != nil || st.Uid != 0 || st.Gid != 0 || perm(st)&0o7022 != 0 {
			_ = unix.Close(fd)
			return -1, errPrecondition
		}
	}
	return fd, nil
}

// readFile reads one root-owned regular file below parent, refusing symlinks,
// group/other-writable files, an unexpected mode and anything over maximum.
var readFile = func(parent int, name string, maximum int, mode uint32) ([]byte, error) {
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	st, err := fstat(fd)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Gid != 0 || perm(st)&0o022 != 0 || perm(st) != mode {
		return nil, errPrecondition
	}
	data, err := io.ReadAll(io.LimitReader(fdReader(fd), int64(maximum)+1))
	if err != nil || len(data) > maximum {
		return nil, errPrecondition
	}
	return data, nil
}

type fdReader int

func (fd fdReader) Read(p []byte) (int, error) {
	n, err := unix.Read(int(fd), p)
	if n == 0 && err == nil && len(p) > 0 {
		return 0, io.EOF
	}
	if n < 0 {
		n = 0
	}
	return n, err
}

// createFile durably creates a new file; an existing name is never replaced.
var createFile = func(parent int, name string, data []byte, mode uint32) error {
	fd, err := unix.Openat(parent, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	for offset := 0; offset < len(data); {
		n, err := unix.Write(fd, data[offset:])
		if err != nil || n <= 0 {
			_ = unix.Close(fd)
			return errPrecondition
		}
		offset += n
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		_ = unix.Close(fd)
		return err
	}
	if err := unix.Fsync(fd); err != nil {
		_ = unix.Close(fd)
		return err
	}
	if err := unix.Close(fd); err != nil {
		return err
	}
	return unix.Fsync(parent)
}

var absent = func(parent int, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return errors.New("existing volume state")
}

// unit returns the systemd mount unit. Supported mount points contain only
// ASCII letters, digits, slash and hyphen, so this is the exact escaping.
func unit(r request) (string, []byte) {
	name := strings.ReplaceAll(strings.ReplaceAll(r.MountPoint[1:], "-", `\x2d`), "/", "-") + ".mount"
	body := "[Unit]\nDescription=CtrlDB approved data volume\n\n[Mount]\n" +
		"What=/dev/disk/by-uuid/" + r.FilesystemUUID + "\nWhere=" + r.MountPoint +
		"\nType=xfs\nOptions=defaults,nodev,nosuid\n\n[Install]\nWantedBy=multi-user.target\n"
	return name, []byte(body)
}

// mountRow is one /proc/self/mountinfo line: mount ID, device, root, mount
// point, mount options, filesystem type and superblock options.
type mountRow struct {
	id, device, root, point, options, fstype, superOptions string
}

func parseMounts(data string) ([]mountRow, error) {
	if len(data) == 0 || len(data) > 1<<20 || !strings.HasSuffix(data, "\n") || !ascii([]byte(data)) {
		return nil, errPrecondition
	}
	var rows []mountRow
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(data, "\n"), "\n") {
		fields := strings.Split(line, " ")
		if len(fields) < 10 || slices.Contains(fields, "") {
			return nil, errPrecondition
		}
		split := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				split = i
				break
			}
		}
		if split < 0 || len(fields) != split+4 || !mountIDPattern.MatchString(fields[0]) || seen[fields[0]] || !devicePattern.MatchString(fields[2]) {
			return nil, errPrecondition
		}
		seen[fields[0]] = true
		rows = append(rows, mountRow{fields[0], fields[2], fields[3], fields[4], fields[5], fields[split+1], fields[split+3]})
	}
	return rows, nil
}

// volumeMount returns the mount ID of the single writable XFS root mount of
// device at point, or "" when mounted is false and nothing uses either.
func volumeMount(rows []mountRow, point, device string, mounted bool) (string, error) {
	var selected []mountRow
	for _, row := range rows {
		if strings.HasPrefix(row.point, point+"/") {
			return "", errPrecondition
		}
		if row.device == device || row.point == point {
			selected = append(selected, row)
		}
	}
	if !mounted {
		return "", require(len(selected) == 0)
	}
	if len(selected) != 1 {
		return "", errPrecondition
	}
	row := selected[0]
	if row.device != device || row.root != "/" || row.point != point || row.fstype != "xfs" {
		return "", errPrecondition
	}
	mountOptions := strings.Split(row.options, ",")
	if !slices.Contains(mountOptions, "nodev") || !slices.Contains(mountOptions, "nosuid") {
		return "", errPrecondition
	}
	for _, value := range []string{row.options, row.superOptions} {
		options := strings.Split(value, ",")
		unique := map[string]bool{}
		for _, option := range options {
			unique[option] = true
		}
		if !slices.Contains(options, "rw") || slices.Contains(options, "ro") || len(unique) != len(options) {
			return "", errPrecondition
		}
	}
	return row.id, nil
}

var readMountRows = func() ([]mountRow, error) {
	data, err := small("/proc/self/mountinfo", 1<<20)
	if err != nil {
		return nil, err
	}
	return parseMounts(string(data))
}

// small reads a bounded kernel or configuration file.
var small = func(path string, maximum int) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) > maximum {
		return nil, errPrecondition
	}
	return data, nil
}

// child is the process group of the running command, killed by abort.
var child struct {
	sync.Mutex
	pid int
}

// childDevicePath is how a command names the device descriptor passed to it:
// it is the child's first extra file (descriptor 3).
const childDevicePath = "/proc/self/fd/3"

// runCommand bounds output and lifetime; a timeout, overflow or abort kills
// the command's whole process group.
var runCommand = func(deadline time.Time, args []string, device *os.File) ([]byte, error) {
	if !now().Before(deadline) || len(args) == 0 || !strings.HasPrefix(args[0], "/") {
		return nil, errPrecondition
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if device != nil {
		cmd.ExtraFiles = []*os.File{device}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	child.Lock()
	child.pid = pid
	child.Unlock()
	kill := func() { _ = syscall.Kill(-pid, syscall.SIGKILL) }
	timer := time.AfterFunc(time.Until(deadline), kill)
	data, readErr := io.ReadAll(io.LimitReader(stdout, 65537))
	if len(data) > 65536 {
		kill()
	}
	waitErr := cmd.Wait()
	timer.Stop()
	child.Lock()
	child.pid = 0
	child.Unlock()
	if readErr != nil || waitErr != nil || len(data) > 65536 || !now().Before(deadline) {
		kill()
		return nil, errPrecondition
	}
	return data, nil
}

// inspectDevice requires the pinned descriptor to be the exact, whole,
// unpartitioned, unused, writable disk of the approved size behind the
// approved Google device alias, distinct from the boot filesystem.
var inspectDevice = func(fd int, r request) (string, string, error) {
	st, err := fstat(fd)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK || st.Uid != 0 || perm(st)&0o002 != 0 {
		return "", "", errPrecondition
	}
	alias, err := statPath("/dev/disk/by-id/google-" + r.DeviceName)
	if err != nil || alias.Dev != st.Dev || alias.Ino != st.Ino || alias.Rdev != st.Rdev {
		return "", "", errPrecondition
	}
	device := fmt.Sprintf("%d:%d", unix.Major(st.Rdev), unix.Minor(st.Rdev))
	root, err := evalSymlinks("/sys/dev/block/" + device)
	if err != nil || !strings.HasPrefix(root, "/sys/devices/") {
		return "", "", errPrecondition
	}
	read := func(name string) []byte {
		data, err := small(root+"/"+name, 4096)
		if err != nil {
			return nil
		}
		return data
	}
	if string(read("dev")) != device+"\n" || !slices.Contains(strings.Split(string(read("uevent")), "\n"), "DEVTYPE=disk") || pathExists(root+"/partition") {
		return "", "", errPrecondition
	}
	for _, name := range []string{"holders", "slaves"} {
		count, _, err := readDir(root + "/" + name)
		if err != nil || count != 0 {
			return "", "", errPrecondition
		}
	}
	_, names, err := readDir(root)
	if err != nil {
		return "", "", errPrecondition
	}
	for _, name := range names {
		if pathExists(root + "/" + name + "/partition") {
			return "", "", errPrecondition
		}
	}
	sectors, err := strconv.ParseInt(strings.TrimSpace(string(read("size"))), 10, 64)
	if err != nil || sectors*512 != r.SizeBytes || string(read("ro")) != "0\n" {
		return "", "", errPrecondition
	}
	boot, err := statPath("/")
	if err != nil || boot.Dev == st.Rdev {
		return "", "", errPrecondition
	}
	return device, root, nil
}

// checkFilesystem requires an XFS superblock carrying the approved UUID.
var checkFilesystem = func(fd int, r request) error {
	block := make([]byte, 512)
	n, err := unix.Pread(fd, block, 0)
	if err != nil || n != 512 || string(block[:4]) != "XFSB" {
		return errPrecondition
	}
	return require(hex.EncodeToString(block[32:48]) == strings.ReplaceAll(r.FilesystemUUID, "-", ""))
}

// uuidDevice is the device number behind the filesystem UUID link.
var uuidDevice = func(uuid string) (uint64, error) {
	st, err := statPath("/dev/disk/by-uuid/" + uuid)
	return st.Rdev, err
}

func uuidMatches(fd int, r request) error {
	st, err := fstat(fd)
	if err != nil {
		return err
	}
	linked, err := uuidDevice(r.FilesystemUUID)
	if err != nil {
		return err
	}
	return require(linked == st.Rdev)
}

var noFstabConflict = func(fd int, r request) error {
	st, err := fstat(fd)
	if err != nil {
		return err
	}
	data, err := small("/etc/fstab", 65536)
	if err != nil || !ascii(data) {
		return errPrecondition
	}
	unescape := func(value string) string {
		return fstabOctal.ReplaceAllStringFunc(value, func(match string) string {
			n, _ := strconv.ParseUint(match[1:], 8, 8)
			return string(rune(n))
		})
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || len(fields) > 6 {
			return errPrecondition
		}
		source, point := unescape(fields[0]), unescape(fields[1])
		if point == r.MountPoint || strings.HasPrefix(point, r.MountPoint+"/") || source == "UUID="+r.FilesystemUUID {
			return errPrecondition
		}
		if strings.HasPrefix(source, "/") {
			var other unix.Stat_t
			if unix.Stat(source, &other) == nil && other.Rdev == st.Rdev {
				return errPrecondition
			}
		}
	}
	return nil
}

// effectiveUnit reads systemd's effective state of the unit; drop-ins, masks,
// another fragment path or a pending reload are refused.
func effectiveUnit(name string, deadline time.Time) error {
	keys := []string{"LoadState", "FragmentPath", "DropInPaths", "UnitFileState", "NeedDaemonReload", "Transient"}
	expected := map[string]string{"LoadState": "loaded", "FragmentPath": "/etc/systemd/system/" + name, "DropInPaths": "",
		"UnitFileState": "enabled", "NeedDaemonReload": "no", "Transient": "no"}
	output, err := runCommand(deadline, []string{"/usr/bin/systemctl", "show", "--all", "--no-pager", "--property=" + strings.Join(keys, ","), name}, nil)
	if err != nil || len(output) > 4096 || !bytes.HasSuffix(output, []byte("\n")) || !ascii(output) {
		return errPrecondition
	}
	observed := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(output), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if _, duplicate := observed[key]; !ok || duplicate {
			return errPrecondition
		}
		observed[key] = value
	}
	if len(observed) != len(expected) {
		return errPrecondition
	}
	for key, value := range expected {
		if got, ok := observed[key]; !ok || got != value {
			return errPrecondition
		}
	}
	return nil
}

func descriptorMountID(fd int) (string, error) {
	data, err := small("/proc/self/fdinfo/"+strconv.Itoa(fd), 4096)
	if err != nil || !ascii(data) {
		return "", errPrecondition
	}
	matches := fdinfoMountID.FindAllStringSubmatch(string(data), -1)
	if len(matches) != 1 {
		return "", errPrecondition
	}
	return matches[0][1], nil
}

// verifyMount checks the device, filesystem UUID, persistent unit and the
// single current mount; it returns the device and mount ID.
var verifyMount = func(fd int, r request, system, wants int, unitName string, unitBody []byte, deadline time.Time) (string, string, error) {
	fail := func() (string, string, error) { return "", "", errPrecondition }
	device, _, err := inspectDevice(fd, r)
	if err != nil || checkFilesystem(fd, r) != nil || uuidMatches(fd, r) != nil {
		return fail()
	}
	body, err := readFile(system, unitName, 4096, 0o644)
	if err != nil || !bytes.Equal(body, unitBody) {
		return fail()
	}
	link := make([]byte, 256)
	n, err := unix.Readlinkat(wants, unitName, link)
	if err != nil || string(link[:n]) != "../"+unitName {
		return fail()
	}
	if effectiveUnit(unitName, deadline) != nil || noFstabConflict(fd, r) != nil {
		return fail()
	}
	rows, err := readMountRows()
	if err != nil {
		return fail()
	}
	mountID, err := volumeMount(rows, r.MountPoint, device, true)
	if err != nil {
		return fail()
	}
	mountFd, err := openDirectory(r.MountPoint)
	if err != nil {
		return fail()
	}
	defer func() { _ = closeFd(mountFd) }()
	deviceStat, err1 := fstat(fd)
	mountStat, err2 := fstat(mountFd)
	if err1 != nil || err2 != nil || mountStat.Dev != deviceStat.Rdev || perm(mountStat) != 0o700 {
		return fail()
	}
	if id, err := descriptorMountID(mountFd); err != nil || id != mountID {
		return fail()
	}
	if rows, err = readMountRows(); err != nil {
		return fail()
	}
	if again, err := volumeMount(rows, r.MountPoint, device, true); err != nil || again != mountID {
		return fail()
	}
	return device, mountID, nil
}

// publishFilesystem lets udev probe the new filesystem. udev needs LOCK_SH;
// holding LOCK_EX through trigger/settle would suppress the probe and leave
// the UUID link missing. Keep a shared lock while udev reads, then reacquire
// exclusive custody and recheck identity and UUID before any mount.
func publishFilesystem(fd int, r request, sysfs string, deadline time.Time) error {
	if _, root, err := inspectDevice(fd, r); err != nil || root != sysfs {
		return errPrecondition
	}
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return err
	}
	if _, err := runCommand(deadline, []string{"/usr/bin/udevadm", "trigger", "--action=change", "--", sysfs}, nil); err != nil {
		return err
	}
	if _, err := runCommand(deadline, []string{"/usr/bin/udevadm", "settle", "--timeout=10"}, nil); err != nil {
		return err
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	if _, root, err := inspectDevice(fd, r); err != nil || root != sysfs {
		return errPrecondition
	}
	if err := checkFilesystem(fd, r); err != nil {
		return err
	}
	return uuidMatches(fd, r)
}

// noSignatures accepts exactly {"signatures":[]} from wipefs --json.
func noSignatures(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	want := []json.Token{json.Delim('{'), "signatures", json.Delim('['), json.Delim(']'), json.Delim('}')}
	for _, expected := range want {
		token, err := decoder.Token()
		if err != nil || token != expected {
			return errPrecondition
		}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errPrecondition
	}
	return nil
}

func preparedFor(r request, unitBody []byte, device, mountID string) preparedReceipt {
	return preparedReceipt{"HostVolumePreparedV1", digest(encode(r)), digest(unitBody), r.FilesystemUUID, device, mountID}
}

func prepare(r request, deadline time.Time, root, system, wants int, device *os.File, unitName string, unitBody []byte) (preparedReceipt, error) {
	fail := func(err error) (preparedReceipt, error) {
		if err == nil {
			err = errPrecondition
		}
		return preparedReceipt{}, err
	}
	fd := int(device.Fd())
	intentName, resultName := ".volume-"+r.OperationID+".intent.json", ".volume-"+r.OperationID+".result.json"
	for _, check := range []struct {
		parent int
		name   string
	}{{root, intentName}, {root, resultName}, {system, unitName}, {wants, unitName}} {
		if err := absent(check.parent, check.name); err != nil {
			return fail(err)
		}
	}
	parent, err := openDirectory(filepath.Dir(r.MountPoint))
	if err != nil {
		return fail(err)
	}
	defer func() { _ = closeFd(parent) }()
	base := filepath.Base(r.MountPoint)
	unmounted := func(deviceName string) error {
		rows, err := readMountRows()
		if err != nil {
			return err
		}
		_, err = volumeMount(rows, r.MountPoint, deviceName, false)
		return err
	}
	if err := absent(parent, base); err != nil {
		return fail(err)
	}
	deviceName, sysfs, err := inspectDevice(fd, r)
	if err != nil || unmounted(deviceName) != nil || noFstabConflict(fd, r) != nil {
		return fail(err)
	}
	signatures, err := runCommand(deadline, []string{"/usr/sbin/wipefs", "--no-act", "--json", childDevicePath}, device)
	if err != nil || noSignatures(signatures) != nil {
		return fail(err)
	}
	// The durable intent precedes every write to disk or host configuration.
	if err := createFile(root, intentName, encode(r), 0o600); err != nil {
		return fail(err)
	}
	if _, _, err := inspectDevice(fd, r); err != nil || unmounted(deviceName) != nil || beforeDeadline(deadline) != nil {
		return fail(err)
	}
	// Deliberately no -f: existing signatures must never be overwritten.
	if _, err := runCommand(deadline, []string{"/usr/sbin/mkfs.xfs", "-q", "-m", "crc=1,uuid=" + r.FilesystemUUID, childDevicePath}, device); err != nil {
		return fail(err)
	}
	if err := checkFilesystem(fd, r); err != nil {
		return fail(err)
	}
	if err := unix.Fsync(fd); err != nil {
		return fail(err)
	}
	if err := publishFilesystem(fd, r, sysfs, deadline); err != nil {
		return fail(err)
	}
	if _, _, err := inspectDevice(fd, r); err != nil || unmounted(deviceName) != nil {
		return fail(err)
	}
	if err := unix.Mkdirat(parent, base, 0o700); err != nil {
		return fail(err)
	}
	if err := unix.Fsync(parent); err != nil {
		return fail(err)
	}
	if _, err := runCommand(deadline, []string{"/usr/bin/mount", "-t", "xfs", "-o", "nodev,nosuid", childDevicePath, r.MountPoint}, device); err != nil {
		return fail(err)
	}
	// The new filesystem root starts with mkfs defaults. Set its mode only
	// after matching the mounted block device; never chmod a fallback path.
	rows, err := readMountRows()
	if err != nil {
		return fail(err)
	}
	mountID, err := volumeMount(rows, r.MountPoint, deviceName, true)
	if err != nil {
		return fail(err)
	}
	if err := chmodMounted(fd, r.MountPoint); err != nil {
		return fail(err)
	}
	if err := createFile(system, unitName, unitBody, 0o644); err != nil {
		return fail(err)
	}
	if err := unix.Symlinkat("../"+unitName, wants, unitName); err != nil {
		return fail(err)
	}
	if err := unix.Fsync(wants); err != nil {
		return fail(err)
	}
	if _, err := runCommand(deadline, []string{"/usr/bin/systemctl", "daemon-reload"}, nil); err != nil {
		return fail(err)
	}
	observedDevice, observedMount, err := verifyMount(fd, r, system, wants, unitName, unitBody, deadline)
	if err != nil || observedDevice != deviceName || observedMount != mountID || beforeDeadline(deadline) != nil {
		return fail(err)
	}
	receipt := preparedFor(r, unitBody, deviceName, mountID)
	if err := createFile(root, resultName, encode(receipt), 0o600); err != nil {
		return fail(err)
	}
	if err := beforeDeadline(deadline); err != nil {
		return fail(err)
	}
	return receipt, nil
}

func chmodMounted(fd int, mountPoint string) error {
	mountFd, err := openDirectory(mountPoint)
	if err != nil {
		return err
	}
	defer func() { _ = closeFd(mountFd) }()
	deviceStat, err1 := fstat(fd)
	mountStat, err2 := fstat(mountFd)
	if err1 != nil || err2 != nil || mountStat.Dev != deviceStat.Rdev {
		return errPrecondition
	}
	if err := unix.Fchmod(mountFd, 0o700); err != nil {
		return err
	}
	return unix.Fsync(mountFd)
}

func verify(r request, root, system, wants, fd int, unitName string, unitBody []byte, expected string, deadline time.Time) (preparedReceipt, error) {
	fail := func() (preparedReceipt, error) { return preparedReceipt{}, errPrecondition }
	intent, err := readFile(root, ".volume-"+r.OperationID+".intent.json", 8192, 0o600)
	if err != nil || !bytes.Equal(intent, encode(r)) {
		return fail()
	}
	raw, err := readFile(root, ".volume-"+r.OperationID+".result.json", 8192, 0o600)
	if err != nil || digest(raw) != expected {
		return fail()
	}
	device, mountID, err := verifyMount(fd, r, system, wants, unitName, unitBody, deadline)
	if err != nil {
		return fail()
	}
	receipt := preparedFor(r, unitBody, device, mountID)
	if !bytes.Equal(raw, encode(receipt)) {
		return fail()
	}
	receipt.Schema = "HostVolumeVerifiedV1"
	return receipt, nil
}

// abort ends the process after a lost heartbeat, signal or expiry. The running
// command's whole process group is killed first; intent records stay.
var abort = func(message string) {
	child.Lock()
	if child.pid > 0 {
		_ = syscall.Kill(-child.pid, syscall.SIGKILL)
	}
	child.Unlock()
	_, _ = io.WriteString(os.Stderr, message+"\n")
	os.Exit(1)
}

// heartbeat requires a "." from the controller at least every five seconds; a
// lost controller or SSH channel cannot leave an unbounded formatter. A nil
// stop never fires; tests use it to end the watch.
func heartbeat(input io.Reader, message string, interval time.Duration, stop <-chan struct{}) {
	received := make(chan byte)
	go func() {
		one := make([]byte, 1)
		for {
			n, err := input.Read(one)
			if err != nil || n != 1 {
				close(received)
				return
			}
			received <- one[0]
		}
	}()
	for {
		select {
		case b, ok := <-received:
			if !ok || b != '.' {
				abort(message)
				return
			}
		case <-time.After(interval):
			abort(message)
			return
		case <-stop:
			return
		}
	}
}

// readRequestLine reads one newline-terminated line byte by byte, so no later
// heartbeat byte is consumed with it.
func readRequestLine(input io.Reader) ([]byte, error) {
	var data []byte
	one := make([]byte, 1)
	for len(data) <= 8192 {
		n, err := input.Read(one)
		if err != nil || n != 1 {
			return nil, errPrecondition
		}
		if one[0] == '\n' {
			return data, nil
		}
		data = append(data, one[0])
	}
	return nil, errPrecondition
}

// guard installs the process-level bounds shared by both programs: root on
// linux/amd64 in the init mount namespace, signals and a startup alarm.
func guard(message string) (func(time.Time), error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || unix.Geteuid() != 0 {
		return nil, errPrecondition
	}
	var self, init unix.Stat_t
	if unix.Stat("/proc/self/ns/mnt", &self) != nil || unix.Stat("/proc/1/ns/mnt", &init) != nil || self.Ino != init.Ino {
		return nil, errPrecondition
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	go func() { <-signals; abort(message) }()
	alarm := time.AfterFunc(10*time.Second, func() { abort(message) })
	return func(deadline time.Time) { alarm.Reset(time.Until(deadline)) }, nil
}

const volumeFailure = "volume preparation refused or incomplete; preserve intent and investigate"

// RunVolume is `ctrldb-agent volume prepare -` or `volume verify <sha256>`.
// It reads one canonical HostVolumeRequestV1 line, then heartbeats on input,
// and writes one receipt line. Any failure exits 1 with a fixed message.
func RunVolume(args []string, input io.Reader, output io.Writer) int {
	if err := runVolume(args, input, output); err != nil {
		_, _ = io.WriteString(os.Stderr, volumeFailure+"\n")
		return 1
	}
	return 0
}

// validVolumeArgs accepts `prepare -` or `verify <sha256>`.
func validVolumeArgs(args []string) bool {
	if len(args) != 2 {
		return false
	}
	return (args[0] == "prepare" && args[1] == "-") || (args[0] == "verify" && sha256Pattern.MatchString(args[1]))
}

func runVolume(args []string, input io.Reader, output io.Writer) error {
	if !validVolumeArgs(args) {
		return errPrecondition
	}
	rearm, err := guard(volumeFailure)
	if err != nil {
		return err
	}
	line, err := readRequestLine(input)
	if err != nil {
		return err
	}
	var r request
	if err := decodeCanonical(line, &r); err != nil {
		return err
	}
	deadline, err := validate(r)
	if err != nil {
		return err
	}
	rearm(deadline)
	go heartbeat(input, volumeFailure, 5*time.Second, nil)
	if err := checkMetadata(r); err != nil {
		return err
	}
	var opened []int
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = unix.Close(opened[i])
		}
	}()
	for _, path := range []string{r.Stack, "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants"} {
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
	flags := unix.O_RDONLY
	if args[0] == "prepare" {
		flags = unix.O_RDWR
	}
	device, err := os.OpenFile("/dev/disk/by-id/google-"+r.DeviceName, flags|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = device.Close() }()
	if err := unix.Flock(int(device.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	unitName, unitBody := unit(r)
	var result preparedReceipt
	if args[0] == "prepare" {
		result, err = prepare(r, deadline, root, system, wants, device, unitName, unitBody)
	} else {
		result, err = verify(r, root, system, wants, int(device.Fd()), unitName, unitBody, args[1], deadline)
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
