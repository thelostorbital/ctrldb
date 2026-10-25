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

type volumeJournal struct {
	before, results int
	refuse, lose    bool
	review          VolumeReview
}

func (j *volumeJournal) BeforeVolume(_ context.Context, r VolumeReview) error {
	j.before++
	j.review = r
	if j.refuse {
		return errors.New("unavailable intent")
	}
	return nil
}
func (j *volumeJournal) RecordVolumeResult(_ context.Context, r VolumeReview, _ VolumeReceipt) error {
	j.results++
	if r != j.review || j.lose {
		return errors.New("unavailable result")
	}
	return nil
}

func volumeRequest(r BootstrapRequest) VolumeRequest {
	return VolumeRequest{"HostVolumeRequestV1", r.OperationID, r.Project, r.Zone, r.InstanceID, "98765", "example-data", 20 << 30, r.SSH.Stack, "/srv/example-data", "12345678-1234-4567-89ab-123456789abc", r.SSH.ExpiresAt}
}

func volumeSSHReply(channel ssh.Channel, conn *ssh.ServerConn, mode string) []byte {
	fault := strings.TrimPrefix(strings.TrimPrefix(mode, "volume-"), "verify-")
	reader := bufio.NewReader(io.LimitReader(channel, 8193))
	data, err := reader.ReadBytes('\n')
	var request VolumeRequest
	if err != nil || json.Unmarshal(data, &request) != nil {
		return data
	}
	if fault == "stall" {
		_ = conn.Wait()
		return data
	}
	if fault == "heartbeat" {
		if next, err := reader.ReadByte(); err != nil || next != '.' {
			return data
		}
	}
	raw, _ := json.Marshal(request)
	receipt := VolumeReceipt{"HostVolumePreparedV1", bootstrapDigest(raw), bootstrapDigest(volumeUnit(request)), request.FilesystemUUID, "8:16", "123"}
	if strings.HasPrefix(mode, "volume-verify") {
		receipt.Schema = "HostVolumeVerifiedV1"
	}
	switch fault {
	case "wrong-uuid":
		receipt.FilesystemUUID = "12345678-1234-4567-89ab-123456789abd"
	case "wrong-request":
		receipt.RequestSHA256 = strings.Repeat("f", 64)
	case "wrong-unit":
		receipt.UnitSHA256 = strings.Repeat("e", 64)
	case "mount":
		receipt.MountID = "124"
	}
	response, _ := json.Marshal(receipt)
	switch fault {
	case "duplicate":
		response = append([]byte(`{"schema":"`+receipt.Schema+`",`), response[1:]...)
	case "overflow":
		response = bytes.Repeat([]byte("x"), 9000)
	case "trailing":
		response = append(response, []byte("{}")...)
	case "secret":
		response = []byte("SYNTHETIC_REMOTE_SECRET")
	}
	_, _ = channel.Write(append(response, '\n'))
	code := uint32(0)
	if fault == "failed-exit" {
		code = 1
	}
	_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
	return data
}

func TestVolumeTransportBindsIntentAndPreservesUncertainResult(t *testing.T) {
	for _, mode := range []string{"ok", "heartbeat", "wrong-uuid", "wrong-request", "wrong-unit", "duplicate", "overflow", "trailing", "failed-exit", "refused-intent", "lost-result", "wrong-host", "canceled", "stall"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, payload, commands := bootstrapSSH(t, strings.Repeat("a", 64), "volume-"+mode)
			request := volumeRequest(access)
			journal := &volumeJournal{refuse: mode == "refused-intent", lose: mode == "lost-result"}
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
			outcome, err := PrepareVolume(ctx, conn, access.SSH, request, journal)
			good := mode == "ok" || mode == "heartbeat"
			if (err == nil) != good {
				t.Fatal("unexpected volume result", err)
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
			if !outcome.DispatchAttempted || journal.before != 1 || journal.review.Request != request || journal.review.ProgramSHA256 != bootstrapDigest(volumeProgram) {
				t.Fatal("unbound volume dispatch")
			}
			raw, _ := json.Marshal(request)
			if !bytes.Equal(<-payload, append(raw, '\n')) {
				t.Fatal("request bytes changed")
			}
			command := <-commands
			if !strings.Contains(command, base64.StdEncoding.EncodeToString(volumeProgram)) || !strings.HasSuffix(command, " prepare -") {
				t.Fatal("formatter command was not pinned")
			}
		})
	}
}

func TestVolumeTransportRejectsInvalidScopeBeforeIntent(t *testing.T) {
	for _, mode := range []string{"zero-disk", "leading-zero-vm", "device-injection", "boot-mount", "zero-uuid", "size", "expired", "extended", "stack"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, _, commands := bootstrapSSH(t, strings.Repeat("a", 64), "volume-ok")
			request := volumeRequest(access)
			switch mode {
			case "zero-disk":
				request.DiskID = "0"
			case "leading-zero-vm":
				request.InstanceID = "0123"
			case "device-injection":
				request.DeviceName = "data;format"
			case "boot-mount":
				request.MountPoint = "/"
			case "zero-uuid":
				request.FilesystemUUID = "00000000-0000-0000-0000-000000000000"
			case "size":
				request.SizeBytes++
			case "expired":
				request.ExpiresAt = time.Now().UTC().Add(-time.Second).Truncate(time.Second)
			case "extended":
				request.ExpiresAt = time.Now().UTC().Add(6 * time.Minute).Truncate(time.Second)
			case "stack":
				request.Stack = "/opt/ctrldb-other"
			}
			journal := &volumeJournal{}
			outcome, err := PrepareVolume(context.Background(), conn, access.SSH, request, journal)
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

func TestVolumeVerificationBindsOriginalReceiptAndMount(t *testing.T) {
	for _, mode := range []string{"ok", "mount"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, _, commands := bootstrapSSH(t, strings.Repeat("a", 64), "volume-verify-"+mode)
			request := volumeRequest(access)
			raw, _ := json.Marshal(request)
			receipt := VolumeReceipt{"HostVolumePreparedV1", bootstrapDigest(raw), bootstrapDigest(volumeUnit(request)), request.FilesystemUUID, "8:16", "123"}
			verified, err := VerifyVolume(context.Background(), conn, access.SSH, request, receipt)
			if mode == "mount" {
				if err == nil || verified != (VolumeReceipt{}) {
					t.Fatal("changed mount accepted")
				}
				return
			}
			if err != nil || verified.Schema != "HostVolumeVerifiedV1" {
				t.Fatal(verified, err)
			}
			raw, _ = json.Marshal(receipt)
			if !strings.HasSuffix(<-commands, " verify "+bootstrapDigest(raw)) {
				t.Fatal("verification omitted original result hash")
			}
		})
	}
}

func TestHistoricalVolumeValidationDoesNotRenewTransportAuthority(t *testing.T) {
	request := VolumeRequest{Schema: "HostVolumeRequestV1", OperationID: "op-0123456789abcdef", Project: "example-project", Zone: "us-central1-a", InstanceID: "12345", DiskID: "67890", DeviceName: "example-data", SizeBytes: 20 << 30, Stack: "/opt/ctrldb-test", MountPoint: "/srv/example-data", FilesystemUUID: "12345678-1234-4567-89ab-123456789abc", ExpiresAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Second)}
	raw, _ := json.Marshal(request)
	prepared := VolumeReceipt{"HostVolumePreparedV1", bootstrapDigest(raw), bootstrapDigest(volumeUnit(request)), request.FilesystemUUID, "8:16", "123"}
	verified := prepared
	verified.Schema = "HostVolumeVerifiedV1"
	if request.valid(time.Now().UTC()) || !ValidHistoricalVolume(request, prepared, verified) {
		t.Fatal("historical evidence renewed authority or rejected the original receipts")
	}
	for _, fault := range []string{"request", "unit", "mount", "schema"} {
		r, p, v := request, prepared, verified
		switch fault {
		case "request":
			r.DiskID = "67891"
		case "unit":
			p.UnitSHA256 = strings.Repeat("f", 64)
		case "mount":
			v.MountID = "124"
		case "schema":
			p.Schema = v.Schema
		}
		if ValidHistoricalVolume(r, p, v) {
			t.Fatal("contradictory historical evidence accepted", fault)
		}
	}
}
