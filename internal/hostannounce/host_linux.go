// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package hostannounce

import (
	"errors"
	"io"
	"net/http"
	"time"

	"golang.org/x/sys/unix"
)

// linuxHost is the only production host: exact descriptor calls, the serial
// line's output processing, and a proxy-free, redirect-free metadata read.
type linuxHost struct{}

func (linuxHost) euid() int { return unix.Geteuid() }

func (linuxHost) metadata(path string) (string, error) {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("metadata redirect") }}
	request, err := http.NewRequest(http.MethodGet, "http://169.254.169.254/computeMetadata/v1/"+path, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Header.Get("Metadata-Flavor") != "Google" {
		return "", errAnnouncement
	}
	value, err := io.ReadAll(io.LimitReader(response.Body, 1025))
	if err != nil || len(value) > 1024 {
		return "", errAnnouncement
	}
	for _, b := range value {
		if b >= 0x80 {
			return "", errAnnouncement
		}
	}
	return string(value), nil
}

func info(st unix.Stat_t) FileInfo {
	kind := st.Mode & unix.S_IFMT
	return FileInfo{Directory: kind == unix.S_IFDIR, Regular: kind == unix.S_IFREG, CharDevice: kind == unix.S_IFCHR,
		Perm: st.Mode & 0o7777, UID: st.Uid, Size: st.Size, Major: unix.Major(st.Rdev), Minor: unix.Minor(st.Rdev)}
}

func (linuxHost) lstat(path string) (FileInfo, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return FileInfo{}, err
	}
	return info(st), nil
}

func (linuxHost) open(path string, flags int) (int, error) {
	switch flags {
	case ReadOnly:
		return unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	case ReadDirectory:
		return unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	case CreateExclusive:
		return unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	case WriteSerial:
		return unix.Open(path, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	}
	return -1, errAnnouncement
}

func (linuxHost) fstat(fd int) (FileInfo, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return FileInfo{}, err
	}
	return info(st), nil
}

func (linuxHost) read(fd int, limit int) ([]byte, error) {
	buffer := make([]byte, limit)
	n, err := unix.Read(fd, buffer)
	if err != nil || n < 0 {
		return nil, errAnnouncement
	}
	return buffer[:n], nil
}

func (linuxHost) write(fd int, data []byte) (int, error) { return unix.Write(fd, data) }
func (linuxHost) mkdir(path string) error                { return unix.Mkdir(path, 0o700) }
func (linuxHost) fsync(fd int) error                     { return unix.Fsync(fd) }
func (linuxHost) close(fd int) error                     { return unix.Close(fd) }

// clearOutputProcessing turns off OPOST so the record's bytes reach the
// serial console unchanged (no newline translation).
func (linuxHost) clearOutputProcessing(fd int) error {
	termios, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return err
	}
	termios.Oflag &^= unix.OPOST
	return unix.IoctlSetTermios(fd, unix.TCSETS, termios)
}

// Run is `ctrldb-bootstrap announce --project P --zone Z --name N --nonce X`.
func Run(args []string, diagnostics io.Writer) int {
	scope, err := ParseArgs(args)
	if err == nil {
		err = announce(linuxHost{}, scope)
	}
	if err != nil {
		_, _ = io.WriteString(diagnostics, errAnnouncement.Error()+"\n")
		return 1
	}
	return 0
}
