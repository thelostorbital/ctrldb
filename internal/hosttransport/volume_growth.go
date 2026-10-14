// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

//go:embed volume_growth.py
var volumeGrowthBody []byte

// Both programs are immutable inputs to the transport review. The shared
// module's __main__ entry point is never executed by the grow receiver.
var volumeGrowthProgram = []byte("import base64,sys,types\n" +
	"volume=types.ModuleType('ctrldb_volume')\n" +
	"exec(base64.b64decode('" + base64.StdEncoding.EncodeToString(volumeProgram) + "'),volume.__dict__)\n" +
	"sys.modules['ctrldb_volume']=volume\n" +
	"exec(base64.b64decode('" + base64.StdEncoding.EncodeToString(volumeGrowthBody) + "'))\n")

var errHostVolumeGrowth = errors.New("host volume growth refused or incomplete; preserve original intent and investigate; do not retry")

// VolumeGrowthRequest binds a new, short-lived operation to the exact historical
// preparation record. The original expiry is evidence, never renewed authority.
// The recorder must establish original cloud custody, verified resize, recovery,
// cost approval, prior-growth lineage and continuous deployment ownership.
type VolumeGrowthRequest struct {
	Schema          string        `json:"schema"`
	OperationID     string        `json:"operationId"`
	OriginalRequest VolumeRequest `json:"originalRequest"`
	OriginalReceipt VolumeReceipt `json:"originalReceipt"`
	OldSizeBytes    int64         `json:"oldSizeBytes"`
	NewSizeBytes    int64         `json:"newSizeBytes"`
	ExpiresAt       time.Time     `json:"expiresAt"`
}

type VolumeGrowthReview struct {
	Request       VolumeGrowthRequest
	ProgramSHA256 string
}

type VolumeGrowthReceipt struct {
	Schema         string `json:"schema"`
	RequestSHA256  string `json:"requestSHA256"`
	FilesystemUUID string `json:"filesystemUUID"`
	Device         string `json:"device"`
	MountID        string `json:"mountId"`
	OldSizeBytes   int64  `json:"oldSizeBytes"`
	NewSizeBytes   int64  `json:"newSizeBytes"`
	BlockSize      int64  `json:"blockSize"`
	DataBlocks     int64  `json:"dataBlocks"`
}

type VolumeGrowthOutcome struct {
	DispatchAttempted bool
	Receipt           *VolumeGrowthReceipt
}

type VolumeGrowthRecorder interface {
	BeforeVolumeGrowth(context.Context, VolumeGrowthReview) error
	RecordVolumeGrowthResult(context.Context, VolumeGrowthReview, VolumeGrowthReceipt) error
}

// VolumeGrowthInspection is a fresh read-only transport result. Imported JSON
// cannot recreate it. The controller still owns cloud custody and approval.
type VolumeGrowthInspection struct {
	request                VolumeGrowthRequest
	receipt                VolumeGrowthReceipt
	observedAt, validUntil time.Time
}

func (v VolumeGrowthInspection) Matches(r VolumeGrowthRequest, now time.Time) bool {
	return v.request == r && r.valid(now) && !v.observedAt.IsZero() && !now.Before(v.observedAt) && now.Before(v.validUntil) && validVolumeGrowthReceipt(v.receipt, r, "HostVolumeGrowthInspectedV1")
}
func (v VolumeGrowthInspection) ObservedAt() time.Time { return v.observedAt }
func (v VolumeGrowthInspection) ValidUntil() time.Time { return v.validUntil }
func (v VolumeGrowthInspection) JSON() []byte {
	raw, _ := json.Marshal(struct {
		Schema                 string
		Request                VolumeGrowthRequest
		Receipt                VolumeGrowthReceipt
		ObservedAt, ValidUntil time.Time
	}{"HostVolumeGrowthInspectionV1", v.request, v.receipt, v.observedAt, v.validUntil})
	return raw
}

// InspectVolumeGrowth owns conn and checks the original mounted volume before
// cloud resize. It creates no intent and cannot dispatch filesystem growth.
func InspectVolumeGrowth(ctx context.Context, conn net.Conn, access Request, request VolumeGrowthRequest) (VolumeGrowthInspection, error) {
	fail := func() (VolumeGrowthInspection, error) { return VolumeGrowthInspection{}, errHostVolumeGrowth }
	if conn == nil {
		return fail()
	}
	defer func() { _ = conn.Close() }()
	started := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || !validVolumeGrowthAccess(access, request, started) {
		return fail()
	}
	until := started.Add(time.Minute)
	if request.ExpiresAt.Before(until) {
		until = request.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	receipt, err := runVolumeGrowth(ctx, conn, access, request, "inspect", "-")
	finished := time.Now().UTC()
	if err != nil || ctx.Err() != nil || finished.Before(started) || !finished.Before(until) {
		return fail()
	}
	result := VolumeGrowthInspection{request, receipt, started, until}
	if !result.Matches(request, finished) {
		return fail()
	}
	return result, nil
}

func (r VolumeGrowthRequest) valid(at time.Time) bool {
	original := r.OriginalRequest
	current := original
	current.ExpiresAt = r.ExpiresAt
	return r.Schema == "HostVolumeGrowthRequestV1" && bootstrapOperation.MatchString(r.OperationID) && r.OperationID != original.OperationID && original.ExpiresAt.Before(at) && original.valid(original.ExpiresAt.Add(-time.Second)) && current.valid(at) && validVolumeReceipt(r.OriginalReceipt, original, "HostVolumePreparedV1") && r.OldSizeBytes >= original.SizeBytes && r.OldSizeBytes < r.NewSizeBytes && r.NewSizeBytes <= 65536<<30 && r.OldSizeBytes%(1<<30) == 0 && r.NewSizeBytes%(1<<30) == 0
}

// GrowVolume owns conn and attempts dispatch once. Incomplete outcomes retain
// the guest create-only intent. The caller must retain its own journal before
// admission and stop on any error, including receipt persistence failure.
func GrowVolume(ctx context.Context, conn net.Conn, access Request, request VolumeGrowthRequest, recorder VolumeGrowthRecorder) (outcome VolumeGrowthOutcome, err error) {
	if conn == nil {
		return outcome, errHostVolumeGrowth
	}
	defer func() { _ = conn.Close() }()
	now := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || recorder == nil || !validVolumeGrowthAccess(access, request, now) {
		return outcome, errHostVolumeGrowth
	}
	review := VolumeGrowthReview{request, bootstrapDigest(volumeGrowthProgram)}
	if recorder.BeforeVolumeGrowth(ctx, review) != nil || ctx.Err() != nil || !request.valid(time.Now().UTC()) {
		return outcome, errHostVolumeGrowth
	}
	outcome.DispatchAttempted = true
	receipt, err := runVolumeGrowth(ctx, conn, access, request, "grow", "-")
	if receipt.Schema != "" {
		outcome.Receipt = &receipt
		if recorder.RecordVolumeGrowthResult(ctx, review, receipt) != nil {
			return outcome, errHostVolumeGrowth
		}
	}
	return outcome, err
}

// VerifyVolumeGrowth reads the original records and current geometry through a
// separately connected pinned SSH session. It cannot dispatch filesystem growth.
func VerifyVolumeGrowth(ctx context.Context, conn net.Conn, access Request, request VolumeGrowthRequest, receipt VolumeGrowthReceipt) (VolumeGrowthReceipt, error) {
	if conn == nil {
		return VolumeGrowthReceipt{}, errHostVolumeGrowth
	}
	defer func() { _ = conn.Close() }()
	if !validVolumeGrowthReceipt(receipt, request, "HostVolumeGrownV1") {
		return VolumeGrowthReceipt{}, errHostVolumeGrowth
	}
	raw, _ := json.Marshal(receipt)
	verified, err := runVolumeGrowth(ctx, conn, access, request, "verify", bootstrapDigest(raw))
	expected := receipt
	expected.Schema = "HostVolumeGrowthVerifiedV1"
	if err != nil || verified != expected {
		return VolumeGrowthReceipt{}, errHostVolumeGrowth
	}
	return verified, nil
}

func validVolumeGrowthAccess(access Request, request VolumeGrowthRequest, at time.Time) bool {
	return request.valid(at) && validBootstrapSSH(access, at) && access.Stack == request.OriginalRequest.Stack && access.ExpiresAt.Equal(request.ExpiresAt)
}

func validVolumeGrowthReceipt(receipt VolumeGrowthReceipt, request VolumeGrowthRequest, schema string) bool {
	size := request.NewSizeBytes
	switch schema {
	case "HostVolumeGrowthInspectedV1":
		size = request.OldSizeBytes
	case "HostVolumeGrownV1", "HostVolumeGrowthVerifiedV1":
	default:
		return false
	}
	raw, err := json.Marshal(request)
	return err == nil && receipt.Schema == schema && receipt.RequestSHA256 == bootstrapDigest(raw) && receipt.FilesystemUUID == request.OriginalRequest.FilesystemUUID && volumeKernelDevice.MatchString(receipt.Device) && positiveVolumeNumber(receipt.MountID) && receipt.OldSizeBytes == request.OldSizeBytes && receipt.NewSizeBytes == request.NewSizeBytes && receipt.BlockSize == 4096 && receipt.DataBlocks == size/4096
}

// ValidHistoricalVolumeGrowth checks saved request/receipt consistency only.
// It does not observe a host or renew expired execution authority.
func ValidHistoricalVolumeGrowth(request VolumeGrowthRequest, grown, verified VolumeGrowthReceipt) bool {
	if !request.valid(request.ExpiresAt.Add(-time.Nanosecond)) || !validVolumeGrowthReceipt(grown, request, "HostVolumeGrownV1") {
		return false
	}
	expected := grown
	expected.Schema = "HostVolumeGrowthVerifiedV1"
	return verified == expected
}

func runVolumeGrowth(ctx context.Context, conn net.Conn, access Request, request VolumeGrowthRequest, mode, expected string) (VolumeGrowthReceipt, error) {
	fail := func() (VolumeGrowthReceipt, error) { return VolumeGrowthReceipt{}, errHostVolumeGrowth }
	if ctx == nil || ctx.Err() != nil || !validVolumeGrowthAccess(access, request, time.Now().UTC()) || (mode != "grow" && mode != "verify" && mode != "inspect") || ((mode == "grow" || mode == "inspect") && expected != "-") || (mode == "verify" && !digestPattern.MatchString(expected)) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, request.ExpiresAt)
	defer cancel()
	access.SessionKeySHA256 = bootstrapDigest(volumeGrowthProgram)
	command := `/usr/bin/sudo -n -- /usr/bin/python3 -I -c 'import base64;exec(base64.b64decode("` + base64.StdEncoding.EncodeToString(volumeGrowthProgram) + `"))' ` + mode + " " + expected
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return fail()
	}
	defer func() { _ = session.Close() }()
	raw, _ := json.Marshal(request)
	if _, err := io.Copy(session, bytes.NewReader(append(raw, '\n'))); err != nil {
		return fail()
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				_ = session.Close()
				return
			case <-ticker.C:
				if _, err := io.WriteString(session, "."); err != nil {
					return
				}
			}
		}
	}()
	defer func() { close(stop); _ = session.Close(); <-stopped }()
	response, readErr := io.ReadAll(io.LimitReader(session, 8193))
	if readErr != nil || len(response) > 8192 {
		return fail()
	}
	waitErr := session.Wait()
	var receipt VolumeGrowthReceipt
	if json.Unmarshal(response, &receipt) != nil {
		return fail()
	}
	canonical, err := json.Marshal(receipt)
	schema := "HostVolumeGrownV1"
	switch mode {
	case "verify":
		schema = "HostVolumeGrowthVerifiedV1"
	case "inspect":
		schema = "HostVolumeGrowthInspectedV1"
	}
	if err != nil || !bytes.Equal(response, append(canonical, '\n')) || !validVolumeGrowthReceipt(receipt, request, schema) {
		return fail()
	}
	if waitErr != nil || ctx.Err() != nil || !time.Now().Before(request.ExpiresAt) {
		return receipt, errHostVolumeGrowth
	}
	return receipt, nil
}
