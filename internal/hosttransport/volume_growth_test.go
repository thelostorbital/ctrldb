// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type volumeGrowthJournal struct {
	before, results int
	refuse, lose    bool
	review          VolumeGrowthReview
}

func (j *volumeGrowthJournal) BeforeVolumeGrowth(_ context.Context, review VolumeGrowthReview) error {
	j.before++
	j.review = review
	if j.refuse {
		return errors.New("synthetic intent refusal")
	}
	return nil
}

func (j *volumeGrowthJournal) RecordVolumeGrowthResult(_ context.Context, review VolumeGrowthReview, _ VolumeGrowthReceipt) error {
	j.results++
	if review != j.review || j.lose {
		return errors.New("synthetic result failure")
	}
	return nil
}

func growthRequest(access BootstrapRequest) VolumeGrowthRequest {
	original := volumeRequest(access)
	original.ExpiresAt = time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	raw, _ := json.Marshal(original)
	receipt := VolumeReceipt{"HostVolumePreparedV1", bootstrapDigest(raw), bootstrapDigest(volumeUnit(original)), original.FilesystemUUID, "8:16", "100"}
	return VolumeGrowthRequest{"HostVolumeGrowthRequestV1", "op-fedcba9876543210", original, receipt, 20 << 30, 40 << 30, access.SSH.ExpiresAt}
}

func growthResult(request VolumeGrowthRequest) VolumeGrowthReceipt {
	raw, _ := json.Marshal(request)
	return VolumeGrowthReceipt{"HostVolumeGrownV1", bootstrapDigest(raw), request.OriginalRequest.FilesystemUUID, "8:16", "123", request.OldSizeBytes, request.NewSizeBytes, 4096, request.NewSizeBytes / 4096}
}

func volumeGrowthSSHReply(channel ssh.Channel, conn *ssh.ServerConn, mode string) []byte {
	inspection := strings.HasPrefix(mode, "growth-inspect-")
	if inspection {
		mode = strings.Replace(mode, "growth-inspect-", "growth-", 1)
	}
	reader := bufio.NewReader(io.LimitReader(channel, 8193))
	data, err := reader.ReadBytes('\n')
	var request VolumeGrowthRequest
	if err != nil || json.Unmarshal(data, &request) != nil {
		return data
	}
	if mode == "growth-stall" {
		_ = conn.Wait()
		return data
	}
	if mode == "growth-heartbeat" {
		if next, err := reader.ReadByte(); err != nil || next != '.' {
			return data
		}
	}
	receipt := growthResult(request)
	if inspection {
		receipt.Schema = "HostVolumeGrowthInspectedV1"
		receipt.DataBlocks = request.OldSizeBytes / 4096
	}
	if strings.HasPrefix(mode, "growth-verify") {
		receipt.Schema = "HostVolumeGrowthVerifiedV1"
	}
	switch mode {
	case "growth-already-grown":
		receipt.DataBlocks = request.NewSizeBytes / 4096
	case "growth-wrong-uuid":
		receipt.FilesystemUUID = "12345678-1234-4567-89ab-123456789abd"
	case "growth-wrong-request":
		receipt.RequestSHA256 = strings.Repeat("f", 64)
	case "growth-short-size":
		receipt.DataBlocks--
	case "growth-verify-mount":
		receipt.MountID = "124"
	}
	response, _ := json.Marshal(receipt)
	switch mode {
	case "growth-duplicate":
		response = append([]byte(`{"schema":"HostVolumeGrownV1",`), response[1:]...)
	case "growth-extra":
		response = append(response[:len(response)-1], []byte(`,"extra":true}`)...)
	case "growth-overflow":
		response = bytes.Repeat([]byte("x"), 9000)
	case "growth-trailing":
		response = append(response, []byte("{}")...)
	}
	_, _ = channel.Write(append(response, '\n'))
	code := uint32(0)
	if mode == "growth-failed-exit" {
		code = 1
	}
	_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
	return data
}

func TestVolumeGrowthInspectionUsesReadOnlyModeAndFreshOpaqueReceipt(t *testing.T) {
	for _, mode := range []string{"ok", "heartbeat", "wrong-uuid", "wrong-request", "short-size", "already-grown", "duplicate", "extra", "overflow", "trailing", "failed-exit", "wrong-host", "canceled", "stall", "expired", "wrong-original"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, payload, commands := bootstrapSSH(t, strings.Repeat("a", 64), "growth-inspect-"+mode)
			r := growthRequest(access)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "wrong-host":
				access.SSH.HostKey = signer(t).PublicKey()
			case "canceled":
				cancel()
			case "stall":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 150*time.Millisecond)
				defer stop()
			case "expired":
				r.ExpiresAt = time.Now().UTC().Add(-time.Second).Truncate(time.Second)
			case "wrong-original":
				r.OriginalReceipt.RequestSHA256 = strings.Repeat("f", 64)
			}
			result, err := InspectVolumeGrowth(ctx, conn, access.SSH, r)
			good := mode == "ok" || mode == "heartbeat"
			if (err == nil) != good {
				t.Fatal("unexpected inspection result", err)
			}
			if !good {
				if result != (VolumeGrowthInspection{}) {
					t.Fatal("failed inspection retained usable evidence")
				}
				if mode == "wrong-host" || mode == "canceled" || mode == "expired" || mode == "wrong-original" {
					select {
					case <-commands:
						t.Fatal("invalid inspection reached command")
					default:
					}
				}
				return
			}
			if !result.Matches(r, time.Now().UTC()) || result.ValidUntil().After(r.ExpiresAt) || result.ValidUntil().Sub(result.ObservedAt()) > time.Minute {
				t.Fatal("unbounded or unbound inspection")
			}
			if result.Matches(r, result.ValidUntil()) || result.Matches(r, result.ObservedAt().Add(-time.Second)) {
				t.Fatal("expired or future receipt matched")
			}
			changed := r
			changed.NewSizeBytes += 1 << 30
			if result.Matches(changed, time.Now().UTC()) {
				t.Fatal("receipt matched another expansion")
			}
			raw, _ := json.Marshal(r)
			if !bytes.Equal(<-payload, append(raw, '\n')) {
				t.Fatal("request changed")
			}
			command := <-commands
			if !strings.Contains(command, base64.StdEncoding.EncodeToString(volumeGrowthProgram)) || !strings.HasSuffix(command, " inspect -") {
				t.Fatal("inspection command not pinned")
			}
			original := result.JSON()
			copy := result.JSON()
			copy[0] = '!'
			if !bytes.Equal(original, result.JSON()) {
				t.Fatal("inspection bytes alias")
			}
		})
	}
}

func TestVolumeGrowthTransportPreservesPartialOutcome(t *testing.T) {
	for _, mode := range []string{"ok", "heartbeat", "wrong-uuid", "wrong-request", "short-size", "duplicate", "extra", "overflow", "trailing", "failed-exit", "refused-intent", "lost-result", "wrong-host", "canceled", "stall"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, payload, commands := bootstrapSSH(t, strings.Repeat("a", 64), "growth-"+mode)
			request := growthRequest(access)
			journal := &volumeGrowthJournal{refuse: mode == "refused-intent", lose: mode == "lost-result"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			if mode == "wrong-host" {
				access.SSH.HostKey = signer(t).PublicKey()
			}
			if mode == "stall" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 150*time.Millisecond)
				defer stop()
			}
			outcome, err := GrowVolume(ctx, conn, access.SSH, request, journal)
			good := mode == "ok" || mode == "heartbeat"
			if (err == nil) != good {
				t.Fatal("unexpected growth result", err)
			}
			retained := good || mode == "failed-exit" || mode == "lost-result"
			if (outcome.Receipt != nil) != retained || (journal.results == 1) != retained {
				t.Fatal("lost or fabricated receipt", outcome, journal)
			}
			if mode == "refused-intent" || mode == "canceled" || mode == "wrong-host" {
				select {
				case <-commands:
					t.Fatal("invalid authority reached remote command")
				default:
				}
			}
			if !good {
				return
			}
			if !outcome.DispatchAttempted || journal.before != 1 || journal.review.Request != request || journal.review.ProgramSHA256 != bootstrapDigest(volumeGrowthProgram) {
				t.Fatal("unbound growth dispatch")
			}
			raw, _ := json.Marshal(request)
			if !bytes.Equal(<-payload, append(raw, '\n')) {
				t.Fatal("request bytes changed")
			}
			command := <-commands
			if !strings.Contains(command, base64.StdEncoding.EncodeToString(volumeGrowthProgram)) || !strings.HasSuffix(command, " grow -") {
				t.Fatal("growth command was not pinned")
			}
		})
	}
}

func TestVolumeGrowthRejectsInvalidScopeBeforeIntent(t *testing.T) {
	for _, mode := range []string{"same-op", "wrong-disk", "wrong-original", "future-original", "shrink", "equal", "old-smaller", "size", "too-large", "expired", "extended", "stack"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, _, commands := bootstrapSSH(t, strings.Repeat("a", 64), "growth-ok")
			request := growthRequest(access)
			switch mode {
			case "same-op":
				request.OperationID = request.OriginalRequest.OperationID
			case "wrong-disk":
				request.OriginalRequest.DiskID = "0"
			case "wrong-original":
				request.OriginalReceipt.RequestSHA256 = strings.Repeat("f", 64)
			case "future-original":
				request.OriginalRequest.ExpiresAt = request.ExpiresAt
			case "shrink":
				request.NewSizeBytes = request.OldSizeBytes - 1<<30
			case "equal":
				request.NewSizeBytes = request.OldSizeBytes
			case "old-smaller":
				request.OldSizeBytes -= 1 << 30
			case "size":
				request.NewSizeBytes++
			case "too-large":
				request.NewSizeBytes = 65537 << 30
			case "expired":
				request.ExpiresAt = time.Now().UTC().Add(-time.Second).Truncate(time.Second)
			case "extended":
				request.ExpiresAt = time.Now().UTC().Add(6 * time.Minute).Truncate(time.Second)
			case "stack":
				access.SSH.Stack = "/opt/ctrldb-other"
			}
			journal := &volumeGrowthJournal{}
			outcome, err := GrowVolume(context.Background(), conn, access.SSH, request, journal)
			if err == nil || outcome.DispatchAttempted || journal.before != 0 {
				t.Fatal("invalid request reached intent or dispatch")
			}
			select {
			case <-commands:
				t.Fatal("invalid request reached SSH")
			default:
			}
		})
	}
}

func TestVolumeGrowthVerificationUsesSeparateReadOnlySession(t *testing.T) {
	for _, mode := range []string{"ok", "mount", "wrong-receipt"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, _, commands := bootstrapSSH(t, strings.Repeat("a", 64), "growth-verify-"+mode)
			request := growthRequest(access)
			receipt := growthResult(request)
			if mode == "wrong-receipt" {
				receipt.DataBlocks--
			}
			verified, err := VerifyVolumeGrowth(context.Background(), conn, access.SSH, request, receipt)
			if mode != "ok" {
				if err == nil || verified != (VolumeGrowthReceipt{}) {
					t.Fatal("changed receipt or mount accepted")
				}
				if mode == "wrong-receipt" {
					select {
					case <-commands:
						t.Fatal("invalid receipt reached SSH")
					default:
					}
				}
				return
			}
			if err != nil || verified.Schema != "HostVolumeGrowthVerifiedV1" {
				t.Fatal(verified, err)
			}
			raw, _ := json.Marshal(receipt)
			if !strings.HasSuffix(<-commands, " verify "+bootstrapDigest(raw)) {
				t.Fatal("verification omitted original result hash")
			}
		})
	}
}

func TestHistoricalVolumeGrowthValidationDoesNotRenewAuthority(t *testing.T) {
	access := BootstrapRequest{SSH: Request{Stack: "/opt/ctrldb-test", ExpiresAt: time.Now().UTC().Add(-time.Minute).Truncate(time.Second)}, OperationID: "op-0123456789abcdef", Project: "example-project", Zone: "us-central1-a", InstanceID: "12345"}
	request := growthRequest(access)
	grown := growthResult(request)
	verified := grown
	verified.Schema = "HostVolumeGrowthVerifiedV1"
	if request.valid(time.Now().UTC()) || !ValidHistoricalVolumeGrowth(request, grown, verified) {
		t.Fatal("historical growth validation renewed authority or refused matching records")
	}
	for _, fault := range []string{"request", "original receipt", "size", "schema", "mount", "geometry", "device", "hash"} {
		r, g, v := request, grown, verified
		switch fault {
		case "request":
			r.OperationID = r.OriginalRequest.OperationID
		case "original receipt":
			r.OriginalReceipt.UnitSHA256 = strings.Repeat("f", 64)
		case "size":
			g.NewSizeBytes++
		case "schema":
			g.Schema = v.Schema
		case "mount":
			v.MountID = "124"
		case "geometry":
			g.DataBlocks--
			v.DataBlocks--
		case "device":
			g.Device = "arbitrary"
			v.Device = "arbitrary"
		case "hash":
			g.RequestSHA256 = strings.Repeat("f", 64)
			v.RequestSHA256 = g.RequestSHA256
		}
		if ValidHistoricalVolumeGrowth(r, g, v) {
			t.Fatal("invalid historical growth", fault)
		}
	}
}
