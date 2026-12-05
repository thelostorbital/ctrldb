// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

var errEnrollmentReadback = errors.New("enrollment readback refused; preserve files and investigate")

// EnrollmentVerification is a read-only observation, not initialization
// admission, original VM custody, release verification or quiescence evidence.
// Field names and order are the controller's wire format.
type EnrollmentVerification struct {
	Schema           string
	SessionKeySHA256 string
	InputSHA256      string
	Intent           []byte
	Result           []byte
}

type enrollmentReadbackFile struct {
	data   []byte
	status hostfs.Status
}

// ReadEnrollment observes the fixed enrollment files below parent/stack and
// checks them against the controller's independently computed digests. Each
// file is read twice; replacement or modification during the observation,
// including a swapped stack directory, refuses. It never repairs or rewrites.
func ReadEnrollment(ctx context.Context, parent *os.Root, stack, keySHA256, inputSHA256, resultSHA256 string) (EnrollmentVerification, error) {
	fail := func() (EnrollmentVerification, error) { return EnrollmentVerification{}, errEnrollmentReadback }
	if ctx == nil || ctx.Err() != nil || parent == nil || !hostlayout.ValidStackName(stack) || !hashPattern.MatchString(keySHA256) || !hashPattern.MatchString(inputSHA256) || !hashPattern.MatchString(resultSHA256) {
		return fail()
	}
	if _, ok := enrollmentReadbackDirectory(parent, false); !ok {
		return fail()
	}
	before, err := parent.Lstat(stack)
	if err != nil || !before.IsDir() || before.Mode()&os.ModeType != os.ModeDir {
		return fail()
	}
	root, err := parent.OpenRoot(stack)
	if err != nil {
		return fail()
	}
	defer func() { _ = root.Close() }()
	rootStatus, ok := enrollmentReadbackDirectory(root, true)
	if opened, err := root.Stat("."); !ok || err != nil || !os.SameFile(before, opened) {
		return fail()
	}
	names := []struct {
		name  string
		limit int64
	}{{"controller-session.pub", 32}, {"operation-input.json", 2 << 20}, {"controller-enrollment.intent.json", 4096}, {"controller-enrollment.result.json", 4096}}
	observe := func() ([]enrollmentReadbackFile, bool) {
		files := make([]enrollmentReadbackFile, len(names))
		for i, file := range names {
			if ctx.Err() != nil {
				return nil, false
			}
			observed, ok := readEnrollmentReadback(root, file.name, file.limit)
			if !ok {
				return nil, false
			}
			files[i] = observed
		}
		return files, true
	}
	first, ok := observe()
	if !ok || len(first[0].data) != 32 || enrollmentDigest(first[0].data) != keySHA256 || enrollmentDigest(first[1].data) != inputSHA256 || enrollmentDigest(first[3].data) != resultSHA256 {
		return fail()
	}
	second, ok := observe()
	if !ok {
		return fail()
	}
	for i := range first {
		if !bytes.Equal(first[i].data, second[i].data) || first[i].status != second[i].status {
			return fail()
		}
	}
	after, err := parent.Lstat(stack)
	finalStatus, finalOK := enrollmentReadbackDirectory(root, true)
	if err != nil || !os.SameFile(before, after) || !finalOK || finalStatus != rootStatus || ctx.Err() != nil {
		return fail()
	}
	return EnrollmentVerification{"HostEnrollmentVerificationV1", keySHA256, inputSHA256, first[2].data, first[3].data}, nil
}

// enrollmentDirectory requires the current user (root in production) to own
// a directory that is not group or other writable; private also requires 0700.
func enrollmentReadbackDirectory(root *os.Root, private bool) (hostfs.Status, bool) {
	directory, err := root.Open(".")
	if err != nil {
		return hostfs.Status{}, false
	}
	defer func() { _ = directory.Close() }()
	info, err := directory.Stat()
	status, statusErr := hostfs.Observe(directory)
	if err != nil || statusErr != nil || !info.IsDir() || status.UID != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || (private && info.Mode().Perm() != 0700) {
		return hostfs.Status{}, false
	}
	return status, true
}

func readEnrollmentReadback(root *os.Root, name string, limit int64) (enrollmentReadbackFile, bool) {
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || before.Size() <= 0 || before.Size() > limit {
		return enrollmentReadbackFile{}, false
	}
	file, err := root.Open(name)
	if err != nil {
		return enrollmentReadbackFile{}, false
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	status, statusErr := hostfs.Observe(file)
	if err != nil || statusErr != nil || !os.SameFile(before, opened) || status.UID != uint32(os.Geteuid()) || status.Links != 1 || status.Size != before.Size() {
		return enrollmentReadbackFile{}, false
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != status.Size {
		return enrollmentReadbackFile{}, false
	}
	afterRead, err := hostfs.Observe(file)
	afterPath, pathErr := root.Lstat(name)
	if err != nil || pathErr != nil || afterRead != status || !os.SameFile(opened, afterPath) || afterPath.Size() != status.Size || !afterPath.ModTime().Equal(opened.ModTime()) {
		return enrollmentReadbackFile{}, false
	}
	return enrollmentReadbackFile{data, status}, true
}

func enrollmentDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
