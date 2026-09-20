// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostvolume

import (
	"strconv"
	"strings"
)

type mount struct{ id, parent, device, root, point, options, fs, source, super string }

// mountinfo's device field is st_dev, not its textual mount source. A selected
// data mount must be the filesystem root, writable, and have no descendant
// mounts or other visible mounts of that device. This rejects boot-directory
// fallback, a bind of a subdirectory, hidden child mounts and ambiguous aliases.
// https://www.kernel.org/doc/html/latest/filesystems/proc.html
func dataMount(data, target, device string) (mount, bool) {
	if len(data) == 0 || len(data) > 1<<20 || !strings.HasSuffix(data, "\n") {
		return mount{}, false
	}
	seen := map[string]bool{}
	var selected mount
	matchingDevice := 0
	for _, line := range strings.Split(strings.TrimSuffix(data, "\n"), "\n") {
		fields := strings.Split(line, " ")
		if len(fields) < 10 {
			return mount{}, false
		}
		for _, field := range fields {
			if field == "" {
				return mount{}, false
			}
		}
		separator := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				separator = i
				break
			}
		}
		if separator < 6 || len(fields) != separator+4 || !canonicalNumber(fields[0], true) || !canonicalNumber(fields[1], true) || seen[fields[0]] || !validDevice(fields[2]) {
			return mount{}, false
		}
		seen[fields[0]] = true
		m := mount{fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[separator+1], fields[separator+2], fields[separator+3]}
		if strings.HasPrefix(m.point, target+"/") {
			return mount{}, false
		}
		if m.device == device {
			matchingDevice++
		}
		if m.point != target {
			continue
		}
		if selected.id != "" || m.root != "/" || m.device != device || m.fs != "ext4" || !writable(m.options) || !writable(m.super) {
			return mount{}, false
		}
		selected = m
	}
	return selected, selected.id != "" && matchingDevice == 1
}
func canonicalNumber(value string, positive bool) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && (!positive || n != 0) && strconv.FormatUint(n, 10) == value
}
func validDevice(value string) bool {
	parts := strings.Split(value, ":")
	return len(parts) == 2 && canonicalNumber(parts[0], false) && canonicalNumber(parts[1], false)
}
func writable(value string) bool {
	seen := map[string]bool{}
	for _, option := range strings.Split(value, ",") {
		if option == "" || option == "ro" || seen[option] {
			return false
		}
		seen[option] = true
	}
	return seen["rw"]
}
func descriptorMount(data string) (string, bool) {
	if len(data) == 0 || len(data) > 4096 {
		return "", false
	}
	found := ""
	for _, line := range strings.Split(data, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key != "mnt_id" {
			continue
		}
		value = strings.TrimSpace(value)
		if found != "" || !canonicalNumber(value, true) {
			return "", false
		}
		found = value
	}
	return found, found != ""
}

// Linux's 64-bit dev_t encoding; this is arithmetic on Fstat output, not a syscall.
// Encoding reference: https://raw.githubusercontent.com/golang/sys/master/unix/dev_linux.go
func linuxDevice(value uint64) string {
	major := (value>>8)&0xfff | (value>>32)&0xfffff000
	minor := value&0xff | (value>>12)&0xffffff00
	return strconv.FormatUint(major, 10) + ":" + strconv.FormatUint(minor, 10)
}
