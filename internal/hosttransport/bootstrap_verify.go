// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"time"
)

//go:embed bootstrap_verify.py
var bootstrapVerifier []byte

// BootstrapVerification records a read-only observation from the independently
// pinned host. It does not establish provider custody, database readiness,
// quiescence, approval or permission to retry installation.
type BootstrapVerification struct {
	Schema          string
	ManifestSHA256  string
	PublicKeySHA256 string
	SignatureSHA256 string
	ResultSHA256    string
	Files           int
	SnapshotSHA256  string
}

// VerifyBootstrapInstallation owns conn and reads installed files, modes,
// activation and the original intent/result over pinned SSH. Caller must obtain
// a fresh connection to the original VM and preserve its custody separately.
// Key/signature hashes and file count must come from independently verified
// release artifacts, never from this remote report. No installation is retried.
func VerifyBootstrapInstallation(ctx context.Context, conn net.Conn, request BootstrapRequest, receipt BootstrapReceipt, keySHA256, signatureSHA256 string, files int) (BootstrapVerification, error) {
	return VerifyBootstrapInstallationWithAccess(ctx, conn, request, request.SSH, receipt, keySHA256, signatureSHA256, files)
}

// VerifyBootstrapInstallationWithAccess permits a fresh read-only SSH session
// after the original installation authorization expires. The original request
// and receipt remain immutable; access must pin the same host, user, release,
// stack and control objects. It never dispatches an installation.
func VerifyBootstrapInstallationWithAccess(ctx context.Context, conn net.Conn, request BootstrapRequest, access Request, receipt BootstrapReceipt, keySHA256, signatureSHA256 string, files int) (BootstrapVerification, error) {
	fail := func() (BootstrapVerification, error) { return BootstrapVerification{}, errBootstrap }
	if conn == nil {
		return fail()
	}
	defer func() { _ = conn.Close() }()
	now := time.Now().UTC()
	if !validBootstrapSSH(access, now) || !validBootstrapSSH(request.SSH, receipt.RecordedAt) || access.User != request.SSH.User || access.Stack != request.SSH.Stack || access.ReleaseSHA256 != request.SSH.ReleaseSHA256 || !bytes.Equal(access.HostKey.Marshal(), request.SSH.HostKey.Marshal()) || (access.ControlRead == nil) != (request.SSH.ControlRead == nil) || (access.ControlRead != nil && *access.ControlRead != *request.SSH.ControlRead) {
		return fail()
	}
	id, idErr := strconv.ParseUint(request.InstanceID, 10, 64)
	if ctx == nil || ctx.Err() != nil || !bootstrapOperation.MatchString(request.OperationID) || !bootstrapProject.MatchString(request.Project) || !bootstrapZone.MatchString(request.Zone) || idErr != nil || id == 0 || strconv.FormatUint(id, 10) != request.InstanceID || !digestPattern.MatchString(keySHA256) || !digestPattern.MatchString(signatureSHA256) || files < 1 || files > 1024 || receipt.Schema != "BootstrapResultV1" || receipt.State != "installed" || receipt.Operation != request.OperationID || receipt.Stack != filepath.Base(request.SSH.Stack) || receipt.Digest != request.SSH.ReleaseSHA256 || receipt.ExpiresAt != request.SSH.ExpiresAt || !receipt.Created || !receipt.ActivationPossible || !receipt.Activated || receipt.RecordedAt.IsZero() || receipt.RecordedAt.Location() != time.UTC || receipt.RecordedAt.After(now.Add(5*time.Second)) || !receipt.RecordedAt.Before(receipt.ExpiresAt) {
		return fail()
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return fail()
	}
	resultSHA := bootstrapDigest(encoded)
	ctx, cancel := context.WithDeadline(ctx, access.ExpiresAt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	command := `/usr/bin/sudo -n -- /usr/bin/python3 -I -c 'import base64;exec(base64.b64decode("` + base64.StdEncoding.EncodeToString(bootstrapVerifier) + `"))' ` + request.SSH.ReleaseSHA256 + " " + keySHA256 + " " + signatureSHA256 + " " + resultSHA + " " + request.OperationID + " " + filepath.Base(request.SSH.Stack)
	// Shared SSH validation pin; no enrollment or controller key is issued.
	access.SessionKeySHA256 = bootstrapDigest(bootstrapVerifier)
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return fail()
	}
	defer func() { _ = session.Close() }()
	if session.input.Close() != nil {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(session, 8193))
	if err != nil || len(raw) > 8192 {
		return fail()
	}
	if session.Wait() != nil || ctx.Err() != nil {
		return fail()
	}
	var v BootstrapVerification
	if json.Unmarshal(raw, &v) != nil {
		return fail()
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || v.Schema != "HostInstallationVerificationV1" || v.ManifestSHA256 != request.SSH.ReleaseSHA256 || v.PublicKeySHA256 != keySHA256 || v.SignatureSHA256 != signatureSHA256 || v.ResultSHA256 != resultSHA || v.Files != files || !digestPattern.MatchString(v.SnapshotSHA256) {
		return fail()
	}
	return v, nil
}
