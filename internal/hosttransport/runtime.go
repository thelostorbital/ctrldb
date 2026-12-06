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
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

var errRuntimeTransfer = errors.New("runtime transfer refused or incomplete; preserve original records and investigate")

// RuntimePayload is supplied by hostruntime.ReviewPayload before resource
// creation. Implementations must honor cancellation and never expose credentials.
// The guest independently checks the actual bytes against its compiled catalog.
type RuntimePayload interface {
	SHA256() string
	Size() int64
	Revalidate(context.Context) error
	WriteTo(context.Context, io.Writer) error
}
type RuntimeReview struct {
	Request             hostoperation.RuntimeTransferRequest
	HostKeySHA256, User string
	Bytes               int64
}
type RuntimeOutcome struct {
	DispatchAttempted bool
	Receipt           *hostoperation.RuntimeTransferReceipt
}
type RuntimeRecorder interface {
	BeforeRuntime(context.Context, RuntimeReview) error
	RecordRuntimeResult(context.Context, RuntimeReview, hostoperation.RuntimeTransferReceipt) error
}

// StageRuntime dials the host only after durable admission. It streams a bounded catalog payload to the fixed
// installed agent command after durable admission. Failure never retries or
// removes partial guest files; valid partial completion evidence is retained.
func StageRuntime(ctx context.Context, dial Dial, access Request, r hostoperation.RuntimeTransferRequest, payload RuntimePayload, recorder RuntimeRecorder) (out RuntimeOutcome, err error) {
	if dial == nil {
		return out, errRuntimeTransfer
	}
	now := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || !runtimeAccess(access, r, now) || payload == nil || recorder == nil {
		return out, errRuntimeTransfer
	}
	ctx, cancel := context.WithDeadline(ctx, r.ExpiresAt)
	defer cancel()
	if payload.SHA256() != r.CatalogSHA256 || payload.Size() != hostruntime.TransferSize() || payload.Size() <= 0 || payload.Revalidate(ctx) != nil {
		return out, errRuntimeTransfer
	}
	review := RuntimeReview{r, bootstrapDigest(access.HostKey.Marshal()), access.User, payload.Size()}
	if recorder.BeforeRuntime(ctx, review) != nil || payload.Revalidate(ctx) != nil || ctx.Err() != nil || !r.ValidAt(time.Now().UTC()) {
		return out, errRuntimeTransfer
	}
	access.SessionKeySHA256 = r.CatalogSHA256
	command := "/usr/bin/sudo -n -- " + access.Stack + "/.release-" + access.ReleaseSHA256 + "/ctrldb-agent stage-runtime --stack " + access.Stack + " --request-sha256 " + r.SHA256()
	out.DispatchAttempted = true
	conn, err := dialHost(ctx, dial, errRuntimeTransfer)
	if err != nil {
		return out, err
	}
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return out, errRuntimeTransfer
	}
	defer func() { _ = session.Close() }()
	sent := make(chan error, 1)
	go func() {
		raw, _ := json.Marshal(r)
		_, sendErr := io.Copy(session, bytes.NewReader(append(raw, '\n')))
		if sendErr == nil {
			bounded := &runtimePayloadWriter{writer: session, remaining: payload.Size()}
			sendErr = payload.WriteTo(ctx, bounded)
			if sendErr == nil && bounded.remaining != 0 {
				sendErr = errRuntimeTransfer
			}
		}
		if closeErr := session.input.Close(); sendErr == nil {
			sendErr = closeErr
		}
		sent <- sendErr
	}()
	raw, readErr := io.ReadAll(io.LimitReader(session, 8193))
	if readErr != nil || len(raw) > 8192 {
		_ = session.Close()
	}
	sendErr := <-sent
	waitErr := session.Wait()
	receipt, valid := runtimeReceipt(raw, r, "HostRuntimeStagedV1", now)
	if !valid {
		return out, errRuntimeTransfer
	}
	out.Receipt = &receipt
	if recorder.RecordRuntimeResult(ctx, review, receipt) != nil || sendErr != nil || readErr != nil || waitErr != nil || ctx.Err() != nil || !r.ValidAt(time.Now().UTC()) {
		return out, errRuntimeTransfer
	}
	return out, nil
}

func runtimeAccess(a Request, r hostoperation.RuntimeTransferRequest, now time.Time) bool {
	return validBootstrapSSH(a, now) && r.ValidAt(now) && a.Stack == r.Stack && a.ReleaseSHA256 == r.BundleSHA256 && a.ExpiresAt.Equal(r.ExpiresAt)
}
func runtimeReceipt(raw []byte, r hostoperation.RuntimeTransferRequest, schema string, started time.Time) (hostoperation.RuntimeTransferReceipt, bool) {
	var v hostoperation.RuntimeTransferReceipt
	if len(raw) > 8192 || json.Unmarshal(raw, &v) != nil {
		return v, false
	}
	canonical, err := json.Marshal(v)
	source, sourceErr := hostruntime.SourceDirectory(r.Stack)
	valid := err == nil && sourceErr == nil && bytes.Equal(raw, append(canonical, '\n')) && v.Schema == schema && v.RequestSHA256 == r.SHA256() && v.CatalogSHA256 == r.CatalogSHA256 && v.SourceDirectory == source && v.RecordedAt.Location() == time.UTC && !v.RecordedAt.IsZero() && !v.RecordedAt.Before(started.Add(-5*time.Second)) && !v.RecordedAt.After(time.Now().UTC().Add(5*time.Second)) && v.RecordedAt.Before(r.ExpiresAt)
	return v, valid
}

type runtimePayloadWriter struct {
	writer    io.Writer
	remaining int64
}

func (w *runtimePayloadWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, errRuntimeTransfer
	}
	n, err := w.writer.Write(p)
	w.remaining -= int64(n)
	return n, err
}

// VerifyRuntime uses a fresh original-host connection and checks the complete
// staged tree and original records without installing or executing runtime files.
func VerifyRuntime(ctx context.Context, conn net.Conn, access Request, r hostoperation.RuntimeTransferRequest, receipt hostoperation.RuntimeTransferReceipt) (hostoperation.RuntimeTransferReceipt, error) {
	if conn == nil {
		return hostoperation.RuntimeTransferReceipt{}, errRuntimeTransfer
	}
	if ctx == nil || ctx.Err() != nil || !runtimeAccess(access, r, time.Now().UTC()) {
		_ = conn.Close()
		return hostoperation.RuntimeTransferReceipt{}, errRuntimeTransfer
	}
	return verifyRuntime(ctx, conn, access, r, receipt, r.ExpiresAt, "")
}

// VerifyRuntimeWithAccess permits a fresh read-only SSH session after the
// transfer authorization expired, as installation readback does. The original
// request, its SSH authorization and the staging receipt stay immutable and
// must have been valid when the receipt was recorded. access must pin the same
// user, stack, release, host key and control objects; its own short expiry
// bounds the session and the host's read-only verification.
func VerifyRuntimeWithAccess(ctx context.Context, conn net.Conn, original, access Request, r hostoperation.RuntimeTransferRequest, receipt hostoperation.RuntimeTransferReceipt) (hostoperation.RuntimeTransferReceipt, error) {
	fail := func() (hostoperation.RuntimeTransferReceipt, error) {
		if conn != nil {
			_ = conn.Close()
		}
		return hostoperation.RuntimeTransferReceipt{}, errRuntimeTransfer
	}
	now := time.Now().UTC()
	if conn == nil || ctx == nil || ctx.Err() != nil || !runtimeAccess(original, r, receipt.RecordedAt) || !validBootstrapSSH(access, now) ||
		access.User != original.User || access.Stack != original.Stack || access.ReleaseSHA256 != original.ReleaseSHA256 ||
		!bytes.Equal(access.HostKey.Marshal(), original.HostKey.Marshal()) || (access.ControlRead == nil) != (original.ControlRead == nil) ||
		(access.ControlRead != nil && *access.ControlRead != *original.ControlRead) ||
		access.ExpiresAt.Location() != time.UTC || access.ExpiresAt.Nanosecond() != 0 || access.ExpiresAt.Sub(now) > 5*time.Minute {
		return fail()
	}
	return verifyRuntime(ctx, conn, access, r, receipt, access.ExpiresAt, " --readback-expires-at "+access.ExpiresAt.Format(time.RFC3339))
}

// verifyRuntime is the shared read-only exchange; callers have validated the
// access and chosen the session deadline.
func verifyRuntime(ctx context.Context, conn net.Conn, access Request, r hostoperation.RuntimeTransferRequest, receipt hostoperation.RuntimeTransferReceipt, deadline time.Time, readbackFlag string) (hostoperation.RuntimeTransferReceipt, error) {
	fail := func() (hostoperation.RuntimeTransferReceipt, error) {
		return hostoperation.RuntimeTransferReceipt{}, errRuntimeTransfer
	}
	defer func() { _ = conn.Close() }()
	raw, _ := json.Marshal(receipt)
	if _, ok := runtimeReceipt(append(bytes.Clone(raw), '\n'), r, "HostRuntimeStagedV1", receipt.RecordedAt); !ok {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	access.SessionKeySHA256 = r.CatalogSHA256
	command := "/usr/bin/sudo -n -- " + access.Stack + "/.release-" + access.ReleaseSHA256 + "/ctrldb-agent verify-runtime --stack " + access.Stack + " --request-sha256 " + r.SHA256() + " --receipt-sha256 " + bootstrapDigest(raw) + readbackFlag
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return fail()
	}
	defer func() { _ = session.Close() }()
	header, _ := json.Marshal(r)
	input := append(append(header, '\n'), append(raw, '\n')...)
	if _, err := io.Copy(session, bytes.NewReader(input)); err != nil {
		return fail()
	}
	if session.input.Close() != nil {
		return fail()
	}
	response, err := io.ReadAll(io.LimitReader(session, 8193))
	if err != nil || len(response) > 8192 || session.Wait() != nil || ctx.Err() != nil {
		return fail()
	}
	got, ok := runtimeReceipt(response, r, "HostRuntimeVerifiedV1", receipt.RecordedAt)
	receipt.Schema = "HostRuntimeVerifiedV1"
	if !ok || got != receipt {
		return fail()
	}
	return got, nil
}
