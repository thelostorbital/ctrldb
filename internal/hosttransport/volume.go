// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
)

var errHostVolume = errors.New("host volume preparation refused or incomplete; preserve original intent and investigate; do not retry")

// Preserve only local classifications, never the original SSH or remote error.
func volumeFailure(ctx context.Context, stage string, cause error) error {
	diagnostic := setupFailure(ctx, stage, cause)
	if prior := SessionFailure(cause); prior != nil {
		diagnostic = &sessionSetupFailure{*prior}
	}
	return errors.Join(errHostVolume, diagnostic)
}

var volumeDevice = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var volumeKernelDevice = regexp.MustCompile(`^(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)$`)

// VolumeRequest must come from a currently approved manifest and the original
// new disk/VM custody. Neither a matching name nor an existing filesystem
// permits formatting. The UUID is generated and durably recorded before use.
type VolumeRequest struct {
	Schema         string    `json:"schema"`
	OperationID    string    `json:"operationId"`
	Project        string    `json:"project"`
	Zone           string    `json:"zone"`
	InstanceID     string    `json:"instanceId"`
	DiskID         string    `json:"diskId"`
	DeviceName     string    `json:"deviceName"`
	SizeBytes      int64     `json:"sizeBytes"`
	Stack          string    `json:"stack"`
	MountPoint     string    `json:"mountPoint"`
	FilesystemUUID string    `json:"filesystemUUID"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

// VolumeReview is recorded before dispatch. ProgramSHA256 is the installed
// release manifest digest; that release pins the ctrldb-agent binary whose
// `volume` command performs the step (internal/hostvolumeprep).
type VolumeReview struct {
	Request       VolumeRequest
	ProgramSHA256 string
}

type VolumeReceipt struct {
	Schema         string `json:"schema"`
	RequestSHA256  string `json:"requestSHA256"`
	UnitSHA256     string `json:"unitSHA256"`
	FilesystemUUID string `json:"filesystemUUID"`
	Device         string `json:"device"`
	MountID        string `json:"mountId"`
}

type VolumeOutcome struct {
	DispatchAttempted bool
	Receipt           *VolumeReceipt
}

type VolumeRecorder interface {
	BeforeVolume(context.Context, VolumeReview) error
	RecordVolumeResult(context.Context, VolumeReview, VolumeReceipt) error
}

func (r VolumeRequest) valid(at time.Time) bool {
	_, layoutErr := hostlayout.New(r.Stack, r.MountPoint)
	return r.Schema == "HostVolumeRequestV1" && bootstrapOperation.MatchString(r.OperationID) && bootstrapProject.MatchString(r.Project) && bootstrapZone.MatchString(r.Zone) && positiveVolumeNumber(r.InstanceID) && positiveVolumeNumber(r.DiskID) && volumeDevice.MatchString(r.DeviceName) && r.SizeBytes >= 1<<30 && r.SizeBytes <= 65536<<30 && r.SizeBytes%(1<<30) == 0 && layoutErr == nil && hostvolume.ValidUUID(r.FilesystemUUID) && r.ExpiresAt.Location() == time.UTC && r.ExpiresAt.Nanosecond() == 0 && at.Before(r.ExpiresAt) && r.ExpiresAt.Sub(at) <= 5*time.Minute
}

func positiveVolumeNumber(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && n != 0 && strconv.FormatUint(n, 10) == value
}

func volumeUnit(r VolumeRequest) []byte {
	return []byte("[Unit]\nDescription=CtrlDB approved data volume\n\n[Mount]\nWhat=/dev/disk/by-uuid/" + r.FilesystemUUID + "\nWhere=" + r.MountPoint + "\nType=xfs\nOptions=defaults,nodev,nosuid\n\n[Install]\nWantedBy=multi-user.target\n")
}

// PrepareVolume owns conn and dispatches at most once. The recorder must retain
// original cloud custody, fresh approval and continuous ownership. EOF or a
// missing heartbeat interrupts the remote child; incomplete outcomes preserve
// the create-only intent and never authorize a second formatting attempt.
func PrepareVolume(ctx context.Context, dial Dial, access Request, request VolumeRequest, recorder VolumeRecorder) (outcome VolumeOutcome, err error) {
	if dial == nil {
		return outcome, errHostVolume
	}
	now := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || recorder == nil || !request.valid(now) || !validBootstrapSSH(access, now) || access.Stack != request.Stack || !access.ExpiresAt.Equal(request.ExpiresAt) {
		return outcome, errHostVolume
	}
	review := VolumeReview{request, access.ReleaseSHA256}
	if recorder.BeforeVolume(ctx, review) != nil || ctx.Err() != nil || !request.valid(time.Now().UTC()) {
		return outcome, errHostVolume
	}
	outcome.DispatchAttempted = true
	conn, err := dialHost(ctx, dial, errHostVolume)
	if err != nil {
		return outcome, err
	}
	defer func() { _ = conn.Close() }()
	receipt, err := runVolume(ctx, conn, access, request, "prepare", "-")
	if receipt.Schema != "" {
		outcome.Receipt = &receipt
		if recorder.RecordVolumeResult(ctx, review, receipt) != nil {
			return outcome, errHostVolume
		}
	}
	return outcome, err
}

// VerifyVolume uses a separately connected pinned SSH session. It reads the
// original intent/result, current mounted device and persistent mount unit;
// it cannot dispatch formatting or repair.
func VerifyVolume(ctx context.Context, conn net.Conn, access Request, request VolumeRequest, receipt VolumeReceipt) (VolumeReceipt, error) {
	if conn == nil {
		return VolumeReceipt{}, volumeFailure(ctx, "volume-verification-connection", nil)
	}
	defer func() { _ = conn.Close() }()
	if !validVolumeReceipt(receipt, request, "HostVolumePreparedV1") {
		return VolumeReceipt{}, volumeFailure(ctx, "volume-verification-receipt", nil)
	}
	raw, _ := json.Marshal(receipt)
	verified, err := runVolume(ctx, conn, access, request, "verify", bootstrapDigest(raw))
	expected := receipt
	expected.Schema = "HostVolumeVerifiedV1"
	if err != nil {
		return VolumeReceipt{}, err
	}
	if verified != expected {
		return VolumeReceipt{}, volumeFailure(ctx, "volume-verification-evidence", nil)
	}
	return verified, nil
}

func validVolumeReceipt(receipt VolumeReceipt, request VolumeRequest, schema string) bool {
	raw, err := json.Marshal(request)
	return err == nil && receipt.Schema == schema && receipt.RequestSHA256 == bootstrapDigest(raw) && receipt.UnitSHA256 == bootstrapDigest(volumeUnit(request)) && receipt.FilesystemUUID == request.FilesystemUUID && volumeKernelDevice.MatchString(receipt.Device) && positiveVolumeNumber(receipt.MountID)
}

// ValidHistoricalVolume checks the original request and matching preparation
// and independent verification receipts at their historical lifetime. It grants
// no transport access, current observation, or permission to repeat preparation.
func ValidHistoricalVolume(request VolumeRequest, prepared, verified VolumeReceipt) bool {
	if !request.valid(request.ExpiresAt.Add(-time.Second)) || !validVolumeReceipt(prepared, request, "HostVolumePreparedV1") {
		return false
	}
	expected := prepared
	expected.Schema = "HostVolumeVerifiedV1"
	return verified == expected
}

// volumeAgentCommand runs the installed release's ctrldb-agent as root. The
// session pin is the digest of this exact command line.
func volumeAgentCommand(access Request, program, mode, expected string) string {
	return "/usr/bin/sudo -n -- " + access.Stack + "/.release-" + access.ReleaseSHA256 + "/ctrldb-agent " + program + " " + mode + " " + expected
}

func runVolume(ctx context.Context, conn net.Conn, access Request, request VolumeRequest, mode, expected string) (VolumeReceipt, error) {
	fail := func(stage string, cause error) (VolumeReceipt, error) {
		return VolumeReceipt{}, volumeFailure(ctx, stage, cause)
	}
	now := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || !request.valid(now) || !validBootstrapSSH(access, now) || access.Stack != request.Stack || !access.ExpiresAt.Equal(request.ExpiresAt) || (mode != "prepare" && mode != "verify") || (mode == "prepare" && expected != "-") || (mode == "verify" && !digestPattern.MatchString(expected)) {
		return fail("volume-request", nil)
	}
	ctx, cancel := context.WithDeadline(ctx, request.ExpiresAt)
	defer cancel()
	command := volumeAgentCommand(access, "volume", mode, expected)
	access.SessionKeySHA256 = bootstrapDigest([]byte(command))
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return fail("volume-session", err)
	}
	defer func() { _ = session.Close() }()
	raw, _ := json.Marshal(request)
	if _, err := io.Copy(session, bytes.NewReader(append(raw, '\n'))); err != nil {
		return fail("volume-input", err)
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
	if readErr != nil {
		return fail("volume-read", readErr)
	}
	if len(response) > 8192 {
		return fail("volume-output-limit", nil)
	}
	waitErr := session.Wait()
	var receipt VolumeReceipt
	if json.Unmarshal(response, &receipt) != nil {
		return fail("volume-json", nil)
	}
	canonical, err := json.Marshal(receipt)
	schema := "HostVolumePreparedV1"
	if mode == "verify" {
		schema = "HostVolumeVerifiedV1"
	}
	if err != nil || !bytes.Equal(response, append(canonical, '\n')) || !validVolumeReceipt(receipt, request, schema) {
		return fail("volume-evidence", nil)
	}
	if waitErr != nil || ctx.Err() != nil || !time.Now().Before(request.ExpiresAt) {
		return receipt, volumeFailure(ctx, "volume-exit", waitErr)
	}
	return receipt, nil
}
