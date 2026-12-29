// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVolumePreservesSafeHandshakeFailure(t *testing.T) {
	for _, verify := range []bool{false, true} {
		conn, access, _, commands := bootstrapSSH(t, strings.Repeat("a", 64), "volume-ok")
		request := volumeRequest(access)
		wire := &failedHandshakeConn{Conn: conn}
		var err error
		if verify {
			raw, _ := json.Marshal(request)
			receipt := VolumeReceipt{"HostVolumePreparedV1", bootstrapDigest(raw), bootstrapDigest(volumeUnit(request)), request.FilesystemUUID, "8:16", "123"}
			var got VolumeReceipt
			got, err = VerifyVolume(context.Background(), wire, access.SSH, request, receipt)
			if got != (VolumeReceipt{}) {
				t.Fatal("failed handshake produced verified receipt")
			}
		} else {
			journal := &volumeJournal{}
			var got VolumeOutcome
			got, err = PrepareVolume(context.Background(), dialed(t, wire), access.SSH, request, journal)
			if !got.DispatchAttempted || got.Receipt != nil || journal.results != 0 {
				t.Fatal("failed handshake lost uncertain dispatch or fabricated receipt")
			}
		}
		failure := SessionFailure(err)
		if !errors.Is(err, errHostVolume) || failure == nil || failure.Stage != "ssh-handshake" || !failure.TimedOut || failure.Canceled {
			t.Fatal("safe handshake diagnostic lost", failure, err)
		}
		raw, _ := json.Marshal(failure)
		if strings.Contains(string(raw)+err.Error(), "sensitive") {
			t.Fatal("original network error retained")
		}
		select {
		case <-commands:
			t.Fatal("failed handshake dispatched a command")
		default:
		}
	}
}

func TestVolumeReadbackFailureClassificationsRemainFailClosed(t *testing.T) {
	cases := map[string]string{
		"mount": "volume-verification-evidence", "wrong-uuid": "volume-evidence",
		"wrong-request": "volume-evidence", "wrong-unit": "volume-evidence",
		"duplicate": "volume-evidence", "overflow": "volume-output-limit",
		"trailing": "volume-json", "secret": "volume-json", "failed-exit": "volume-exit",
		"canceled": "volume-request", "stall": "", "bad-receipt": "volume-verification-receipt",
	}
	for mode, want := range cases {
		t.Run(mode, func(t *testing.T) {
			conn, access, _, commands := bootstrapSSH(t, strings.Repeat("a", 64), "volume-verify-"+mode)
			request := volumeRequest(access)
			raw, _ := json.Marshal(request)
			receipt := VolumeReceipt{"HostVolumePreparedV1", bootstrapDigest(raw), bootstrapDigest(volumeUnit(request)), request.FilesystemUUID, "8:16", "123"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			if mode == "stall" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 150*time.Millisecond)
				defer stop()
			}
			if mode == "bad-receipt" {
				receipt.RequestSHA256 = strings.Repeat("f", 64)
			}
			got, err := VerifyVolume(ctx, conn, access.SSH, request, receipt)
			failure := SessionFailure(err)
			if !errors.Is(err, errHostVolume) || got != (VolumeReceipt{}) || failure == nil || (want != "" && failure.Stage != want) {
				t.Fatal("failed verification lost classification or returned evidence", got, failure, err)
			}
			if mode == "canceled" && !failure.Canceled || mode == "stall" && !failure.TimedOut {
				t.Fatal("lost interruption classification", failure)
			}
			raw, _ = json.Marshal(failure)
			if strings.Contains(string(raw)+err.Error(), "SYNTHETIC_REMOTE_SECRET") {
				t.Fatal("remote output retained in diagnostic")
			}
			if mode == "canceled" || mode == "bad-receipt" {
				select {
				case <-commands:
					t.Fatal("invalid readback dispatched")
				default:
				}
			}
		})
	}
}
