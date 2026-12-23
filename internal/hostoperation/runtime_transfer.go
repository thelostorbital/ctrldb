// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type RuntimeTransferRequest struct {
	Schema        string    `json:"schema"`
	OperationID   string    `json:"operationId"`
	Project       string    `json:"project"`
	Zone          string    `json:"zone"`
	InstanceID    string    `json:"instanceId"`
	BootDevice    string    `json:"bootDevice"`
	DataDevice    string    `json:"dataDevice"`
	Stack         string    `json:"stack"`
	BundleSHA256  string    `json:"bundleSHA256"`
	CatalogSHA256 string    `json:"catalogSHA256"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

type RuntimeTransferReceipt struct {
	Schema          string    `json:"schema"`
	RequestSHA256   string    `json:"requestSHA256"`
	CatalogSHA256   string    `json:"catalogSHA256"`
	SourceDirectory string    `json:"sourceDirectory"`
	RecordedAt      time.Time `json:"recordedAt"`
}

func (r RuntimeTransferRequest) ValidAt(now time.Time) bool {
	_, err := hostruntime.SourceDirectory(r.Stack)
	id, idErr := strconv.ParseUint(r.InstanceID, 10, 64)
	return idErr == nil && id > 0 && strconv.FormatUint(id, 10) == r.InstanceID && r.Schema == "HostRuntimeTransferV1" && operationPattern.MatchString(r.OperationID) && projectPattern.MatchString(r.Project) && zonePattern.MatchString(r.Zone) && instancePattern.MatchString(r.InstanceID) && r.InstanceID != "0" && devicePattern.MatchString(r.BootDevice) && devicePattern.MatchString(r.DataDevice) && r.BootDevice != r.DataDevice && err == nil && hashPattern.MatchString(r.BundleSHA256) && r.CatalogSHA256 == hostruntime.CatalogSHA256() && r.ExpiresAt.Location() == time.UTC && r.ExpiresAt.Nanosecond() == 0 && !now.IsZero() && now.Before(r.ExpiresAt) && r.ExpiresAt.Sub(now) <= 5*time.Minute
}
func (r RuntimeTransferRequest) SHA256() string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// StageRuntime consumes only compiled-catalog bytes on the authenticated original
// guest. The controller remains responsible for approval and continuous cloud
// ownership. No claim, daemon, package script or database is started here.
func StageRuntime(ctx context.Context, root *os.Root, r RuntimeTransferRequest, input io.Reader, releaseKey []byte, version string) (RuntimeTransferReceipt, error) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return RuntimeTransferReceipt{}, errRuntimeTransfer
	}
	client := metadataClient()
	defer client.CloseIdleConnections()
	return stageRuntime(ctx, root, r, input, releaseKey, version, client)
}

var errRuntimeTransfer = errors.New("runtime staging refused or incomplete; preserve original records and investigate")

type runtimeTransferAuthority struct {
	root       *os.Root
	request    RuntimeTransferRequest
	releaseKey []byte
	version    string
	client     *http.Client
	records    map[string]enrollmentFileRecord
	targets    []hostruntime.InstallTarget
	receipts   int
	started    bool
	// A read-only verification may run after the transfer authorization
	// expired. It is then bounded by a separate short readback deadline and
	// requires the original request to have been valid when its receipt was
	// recorded. Staging never sets these fields.
	verifyUntil, verifyRecordedAt time.Time
}

// validFor keeps the transfer request strict for staging and switches only a
// read-only verification to historical validity plus its readback deadline.
func (a *runtimeTransferAuthority) validFor(now time.Time) bool {
	if a.verifyUntil.IsZero() {
		return a.request.ValidAt(now)
	}
	return validRuntimeReadbackDeadline(a.verifyUntil, now) && a.request.ValidAt(a.verifyRecordedAt)
}

// validRuntimeReadbackDeadline accepts a UTC, second-precision deadline in
// the future and at most five minutes away, matching transfer authorizations.
func validRuntimeReadbackDeadline(until, now time.Time) bool {
	return until.Location() == time.UTC && until.Nanosecond() == 0 && !now.IsZero() && now.Before(until) && until.Sub(now) <= 5*time.Minute
}

func stageRuntime(ctx context.Context, root *os.Root, r RuntimeTransferRequest, input io.Reader, key []byte, version string, client *http.Client) (RuntimeTransferReceipt, error) {
	fail := func() (RuntimeTransferReceipt, error) { return RuntimeTransferReceipt{}, errRuntimeTransfer }
	if ctx == nil || ctx.Err() != nil || input == nil || !r.ValidAt(walltime.Now()) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, r.ExpiresAt)
	defer cancel()
	a := &runtimeTransferAuthority{root: root, request: r, releaseKey: bytes.Clone(key), version: version, client: client, records: map[string]enrollmentFileRecord{}}
	if a.Revalidate(ctx) != nil {
		return fail()
	}
	source, _ := hostruntime.SourceDirectory(r.Stack)
	for _, name := range []string{"runtime-transfer.intent.json", "runtime-transfer.files.json", "runtime-transfer.result.json", filepath.Base(source)} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return fail()
		}
	}
	// Intent precedes even the source directory. Existing/partial state is never
	// adopted, overwritten, cleaned up or retried by this protocol.
	if a.write("runtime-transfer.intent.json", r) != nil || a.Revalidate(ctx) != nil {
		return fail()
	}
	if root.Mkdir(filepath.Base(source), 0700) != nil || syncRoot(root) != nil {
		return fail()
	}
	staged, err := root.OpenRoot(filepath.Base(source))
	if err != nil {
		return fail()
	}
	defer func() { _ = staged.Close() }()
	installed, err := hostruntime.Receive(ctx, staged, input, a)
	if err != nil {
		return fail()
	}
	defer installed.Close()
	if a.Revalidate(ctx) != nil || installed.Revalidate(ctx) != nil || a.receipts != len(a.targets) {
		return fail()
	}
	receipt := RuntimeTransferReceipt{"HostRuntimeStagedV1", r.SHA256(), r.CatalogSHA256, source, walltime.Now()}
	if a.write("runtime-transfer.result.json", receipt) != nil || a.Revalidate(ctx) != nil {
		return fail()
	}
	return receipt, nil
}

func (a *runtimeTransferAuthority) Revalidate(ctx context.Context) error {
	if a == nil || ctx == nil || ctx.Err() != nil || a.root == nil || a.root.Name() != a.request.Stack || a.version == "" || !a.validFor(walltime.Now()) {
		return errRuntimeTransfer
	}
	info, err := a.root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !hostfs.RootOwnedByCurrentUser(a.root) {
		return errRuntimeTransfer
	}
	current, err := os.Lstat(a.root.Name())
	if err != nil || !os.SameFile(info, current) {
		return errRuntimeTransfer
	}
	for _, name := range []string{claimName, "controller-enrollment.intent.json", "controller-enrollment.result.json", "controller-session.pub", "operation-input.json"} {
		if _, err := a.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errRuntimeTransfer
		}
	}
	for name, record := range a.records {
		current, err := a.root.Lstat(name)
		if err != nil || !os.SameFile(current, record.identity) {
			return errRuntimeTransfer
		}
		raw, err := readEnrollmentFile(a.root, name, 32768)
		if err != nil || !bytes.Equal(raw, record.data) {
			return errRuntimeTransfer
		}
	}
	bundle, err := hostinstall.Inspect(ctx, a.root, a.releaseKey)
	if err != nil || bundle.Version() != a.version || bundle.Digest() != a.request.BundleSHA256 {
		return errRuntimeTransfer
	}
	r := a.request
	if verifyHostIdentity(ctx, a.client, Request{Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, BootDevice: r.BootDevice, DataDevice: r.DataDevice}) != nil {
		return errRuntimeTransfer
	}
	return nil
}
func (a *runtimeTransferAuthority) write(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 32768 {
		return errRuntimeTransfer
	}
	identity, err := writeEnrollmentFileIdentity(a.root, name, raw)
	if err != nil {
		return errRuntimeTransfer
	}
	a.records[name] = enrollmentFileRecord{bytes.Clone(raw), identity}
	return nil
}
func (a *runtimeTransferAuthority) BeforeInstall(ctx context.Context, digest string, targets []hostruntime.InstallTarget) error {
	if a.started || digest != a.request.CatalogSHA256 || !hostruntime.ValidInstallTargets(targets) || a.Revalidate(ctx) != nil {
		return errRuntimeTransfer
	}
	a.started = true
	a.targets = append([]hostruntime.InstallTarget(nil), targets...)
	return a.write("runtime-transfer.files.json", struct {
		Schema, CatalogSHA256 string
		Targets               []hostruntime.InstallTarget
	}{"HostRuntimeTransferFilesV1", digest, targets})
}
func (a *runtimeTransferAuthority) RecordInstalled(ctx context.Context, r hostruntime.InstallReceipt) error {
	if ctx == nil || ctx.Err() != nil || !a.started || a.receipts >= len(a.targets) || r.Schema != "HostRuntimeStagedV1" || r.CatalogSHA256 != a.request.CatalogSHA256 || r.Target != a.targets[a.receipts] || r.ObservedAt.IsZero() || r.ObservedAt.Location() != time.UTC || r.ObservedAt.After(walltime.Now()) {
		return errRuntimeTransfer
	}
	a.receipts++
	return a.write(fmt.Sprintf("runtime-transfer.%03d.json", a.receipts), r)
}

// VerifyStagedRuntime reads the original request/result and independently hashes
// the source tree. It cannot create, install, repair or execute files.
func VerifyStagedRuntime(ctx context.Context, root *os.Root, r RuntimeTransferRequest, receipt RuntimeTransferReceipt, key []byte, version string) (RuntimeTransferReceipt, error) {
	if !r.ValidAt(walltime.Now()) {
		return RuntimeTransferReceipt{}, errRuntimeTransfer
	}
	return verifyStagedRuntime(ctx, root, r, receipt, key, version, time.Time{})
}

// VerifyStagedRuntimeUntil performs the same read-only verification after the
// transfer authorization may have expired. until is a fresh readback deadline
// (UTC, second precision, at most five minutes away); the original request
// must have been valid when the staging receipt was recorded.
func VerifyStagedRuntimeUntil(ctx context.Context, root *os.Root, r RuntimeTransferRequest, receipt RuntimeTransferReceipt, key []byte, version string, until time.Time) (RuntimeTransferReceipt, error) {
	if !validRuntimeReadbackDeadline(until, walltime.Now()) || !r.ValidAt(receipt.RecordedAt) {
		return RuntimeTransferReceipt{}, errRuntimeTransfer
	}
	return verifyStagedRuntime(ctx, root, r, receipt, key, version, until)
}

func verifyStagedRuntime(ctx context.Context, root *os.Root, r RuntimeTransferRequest, receipt RuntimeTransferReceipt, key []byte, version string, until time.Time) (RuntimeTransferReceipt, error) {
	fail := func() (RuntimeTransferReceipt, error) { return RuntimeTransferReceipt{}, errRuntimeTransfer }
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	client := metadataClient()
	defer client.CloseIdleConnections()
	a := &runtimeTransferAuthority{root: root, request: r, releaseKey: bytes.Clone(key), version: version, client: client, records: map[string]enrollmentFileRecord{}}
	if !until.IsZero() {
		a.verifyUntil, a.verifyRecordedAt = until, receipt.RecordedAt
	}
	if a.Revalidate(ctx) != nil {
		return fail()
	}
	requestRaw, _ := json.Marshal(r)
	resultRaw, _ := json.Marshal(receipt)
	for name, want := range map[string][]byte{"runtime-transfer.intent.json": requestRaw, "runtime-transfer.result.json": resultRaw} {
		got, err := readEnrollmentFile(root, name, 32768)
		if err != nil || !bytes.Equal(got, want) {
			return fail()
		}
	}
	source, _ := hostruntime.SourceDirectory(r.Stack)
	if receipt.Schema != "HostRuntimeStagedV1" || receipt.RequestSHA256 != r.SHA256() || receipt.CatalogSHA256 != r.CatalogSHA256 || receipt.SourceDirectory != source || receipt.RecordedAt.IsZero() || receipt.RecordedAt.Location() != time.UTC || receipt.RecordedAt.After(walltime.Now()) || !receipt.RecordedAt.Before(r.ExpiresAt) {
		return fail()
	}
	payload, err := hostruntime.ReviewPayload(ctx, source)
	if err != nil {
		return fail()
	}
	defer payload.Close()
	if a.Revalidate(ctx) != nil {
		return fail()
	}
	receipt.Schema = "HostRuntimeVerifiedV1"
	return receipt, nil
}
