// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

var errEnrollment = errors.New("session enrollment refused or incomplete; preserve existing files and investigate")

type enrollmentFileRecord struct {
	data     []byte
	identity os.FileInfo
}

type SessionEnrollmentInput struct {
	Schema      string          `json:"schema"`
	PublicKey   []byte          `json:"publicKey"`
	RunnerInput json.RawMessage `json:"runnerInput"`
}
type SessionEnrollmentReceipt struct {
	Schema           string    `json:"schema"`
	OperationID      string    `json:"operationId"`
	SessionKeySHA256 string    `json:"sessionKeySHA256"`
	InputSHA256      string    `json:"inputSHA256"`
	BundleSHA256     string    `json:"bundleSHA256"`
	RecordedAt       time.Time `json:"recordedAt"`
	ExpiresAt        time.Time `json:"expiresAt"`
}

// EnrollSession trusts only the independently supplied key pin and installed
// release anchor. Caller must authenticate and approve the original stack root.
// Enrollment cannot authorize a claim: a later exact signed admission is still
// required. Files are create-only; failure is never rolled back or retried.
func EnrollSession(ctx context.Context, root *os.Root, raw, releaseKey []byte, version, pinnedKey string) (SessionEnrollmentReceipt, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return SessionEnrollmentReceipt{}, errEnrollment
	}
	client := metadataClient()
	defer client.CloseIdleConnections()
	return enrollSession(ctx, root, raw, releaseKey, version, pinnedKey, client)
}
func enrollSession(ctx context.Context, root *os.Root, raw, releaseKey []byte, version, pinnedKey string, client *http.Client) (SessionEnrollmentReceipt, error) {
	fail := func() (SessionEnrollmentReceipt, error) { return SessionEnrollmentReceipt{}, errEnrollment }
	if ctx == nil || ctx.Err() != nil || root == nil || len(raw) == 0 || len(raw) > 3<<20 || version == "" || !hashPattern.MatchString(pinnedKey) {
		return fail()
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !hostfs.RootOwnedByCurrentUser(root) {
		return fail()
	}
	var enrollment SessionEnrollmentInput
	if json.Unmarshal(raw, &enrollment) != nil {
		return fail()
	}
	canonical, err := json.Marshal(enrollment)
	if err != nil || !bytes.Equal(raw, canonical) || enrollment.Schema != "HostSessionEnrollmentV1" || len(enrollment.PublicKey) != ed25519.PublicKeySize {
		return fail()
	}
	keyHash := sha256.Sum256(enrollment.PublicKey)
	if hex.EncodeToString(keyHash[:]) != pinnedKey {
		return fail()
	}
	input, err := ParseRunnerInput(enrollment.RunnerInput, walltime.Now())
	if err != nil {
		return fail()
	}
	if input.input.Request.EscrowControllerKeySHA256 != pinnedKey || input.input.Request.PBMControllerKeySHA256 != pinnedKey {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, input.input.Request.ExpiresAt)
	defer cancel()
	bundle, err := hostinstall.Inspect(ctx, root, releaseKey)
	if err != nil || bundle.Version() != version || bundle.Digest() != input.BundleSHA256() {
		return fail()
	}
	if verifyHostIdentity(ctx, client, input.input.Request) != nil {
		return fail()
	}
	for _, name := range []string{claimName, "controller-enrollment.intent.json", "controller-enrollment.result.json", "controller-session.pub", "operation-input.json"} {
		if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return fail()
		}
	}
	digest := sha256.Sum256(input.data)
	receipt := SessionEnrollmentReceipt{"HostSessionEnrollmentIntentV1", input.input.Request.OperationID, pinnedKey, hex.EncodeToString(digest[:]), bundle.Digest(), walltime.Now(), input.input.Request.ExpiresAt}
	intent, err := json.Marshal(receipt)
	if err != nil {
		return fail()
	}
	// Create intent first. A competing enrollment loses this create-only fence
	// before it can install a different session key or operation input.
	for _, file := range []struct {
		name string
		data []byte
	}{{"controller-enrollment.intent.json", intent}, {"controller-session.pub", enrollment.PublicKey}, {"operation-input.json", input.data}} {
		if ctx.Err() != nil || writeEnrollmentFile(root, file.name, file.data) != nil {
			return fail()
		}
	}
	current, err := hostinstall.Inspect(ctx, root, releaseKey)
	if err != nil || current.Digest() != bundle.Digest() || ctx.Err() != nil {
		return fail()
	}
	receipt.Schema = "HostSessionEnrollmentResultV1"
	receipt.RecordedAt = walltime.Now()
	result, err := json.Marshal(receipt)
	if err != nil || ctx.Err() != nil || writeEnrollmentFile(root, "controller-enrollment.result.json", result) != nil {
		return fail()
	}
	return receipt, nil
}
func writeEnrollmentFile(root *os.Root, name string, data []byte) error {
	_, err := writeEnrollmentFileIdentity(root, name, data)
	return err
}
func writeEnrollmentFileIdentity(root *os.Root, name string, data []byte) (os.FileInfo, error) {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, errEnrollment
	}
	defer func() { _ = file.Close() }()
	n, err := file.Write(data)
	if err != nil || n != len(data) || file.Sync() != nil {
		return nil, errEnrollment
	}
	identity, err := file.Stat()
	if err != nil || !identity.Mode().IsRegular() || identity.Mode().Perm() != 0600 || !hostfs.OwnedByCurrentUser(file) || syncRoot(root) != nil {
		return nil, errEnrollment
	}
	observed, err := root.Lstat(name)
	if err != nil || !os.SameFile(identity, observed) {
		return nil, errEnrollment
	}
	check, err := root.Open(name)
	if err != nil {
		return nil, errEnrollment
	}
	defer func() { _ = check.Close() }()
	opened, err := check.Stat()
	if err != nil || !os.SameFile(identity, opened) || !hostfs.OwnedByCurrentUser(check) {
		return nil, errEnrollment
	}
	read, err := io.ReadAll(io.LimitReader(check, int64(len(data))+1))
	if err != nil || !bytes.Equal(read, data) {
		return nil, errEnrollment
	}
	return identity, nil
}

// VerifyEnrollment checks that both durable enrollment records describe these
// exact inputs and the independently pinned key. This is completion evidence,
// not execution authority; signed controller admission remains mandatory.
func (v ValidatedRunnerInput) VerifyEnrollment(intent, result []byte, pinnedKey string, now time.Time) error {
	if len(v.data) == 0 || !hashPattern.MatchString(pinnedKey) || now.IsZero() || !now.Before(v.input.Request.ExpiresAt) || v.input.Request.EscrowControllerKeySHA256 != pinnedKey || v.input.Request.PBMControllerKeySHA256 != pinnedKey {
		return errEnrollment
	}
	sum := sha256.Sum256(v.data)
	var previous time.Time
	for i, raw := range [][]byte{intent, result} {
		if len(raw) == 0 || len(raw) > 4096 {
			return errEnrollment
		}
		var record SessionEnrollmentReceipt
		if json.Unmarshal(raw, &record) != nil {
			return errEnrollment
		}
		canonical, err := json.Marshal(record)
		if err != nil || !bytes.Equal(canonical, raw) || record.RecordedAt.IsZero() || record.RecordedAt.Location() != time.UTC || record.RecordedAt.After(now) || (!previous.IsZero() && record.RecordedAt.Before(previous)) {
			return errEnrollment
		}
		schema := "HostSessionEnrollmentIntentV1"
		if i == 1 {
			schema = "HostSessionEnrollmentResultV1"
		}
		expected := SessionEnrollmentReceipt{schema, v.input.Request.OperationID, pinnedKey, hex.EncodeToString(sum[:]), v.BundleSHA256(), record.RecordedAt, v.input.Request.ExpiresAt}
		if record != expected {
			return errEnrollment
		}
		previous = record.RecordedAt
	}
	return nil
}
