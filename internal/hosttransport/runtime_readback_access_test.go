// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

// expiredRuntimeTransfer rebinds a fresh fixture connection's access as the
// readback credential and models the original transfer as already expired.
func expiredRuntimeTransfer(t *testing.T, mode string) (Request, Request, hostoperation.RuntimeTransferRequest, hostoperation.RuntimeTransferReceipt, func() (hostoperation.RuntimeTransferReceipt, error), <-chan runtimeExchange) {
	t.Helper()
	conn, access, r, exchanges := runtimeSSH(t, mode)
	expired := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Second)
	original := access
	original.ExpiresAt = expired
	r.ExpiresAt = expired
	source, _ := hostruntime.SourceDirectory(r.Stack)
	receipt := hostoperation.RuntimeTransferReceipt{Schema: "HostRuntimeStagedV1", RequestSHA256: r.SHA256(), CatalogSHA256: r.CatalogSHA256, SourceDirectory: source, RecordedAt: expired.Add(-2 * time.Minute)}
	call := func() (hostoperation.RuntimeTransferReceipt, error) {
		return VerifyRuntimeWithAccess(context.Background(), conn, original, access, r, receipt)
	}
	return original, access, r, receipt, call, exchanges
}

// Attempt44 (2026-10-17) lost its runtime readback because the single transfer
// certificate expired first. A fresh read-only credential must verify the
// original receipt, and the host must receive the readback deadline.
func TestRuntimeReadbackUsesFreshAccessAfterTransferExpiry(t *testing.T) {
	_, access, r, receipt, call, exchanges := expiredRuntimeTransfer(t, "valid")
	got, err := call()
	if err != nil || got.Schema != "HostRuntimeVerifiedV1" || got.RequestSHA256 != r.SHA256() || !got.RecordedAt.Equal(receipt.RecordedAt) {
		t.Fatal("readback with fresh access", got, err)
	}
	exchange := <-exchanges
	if !strings.HasSuffix(exchange.command, " --readback-expires-at "+access.ExpiresAt.Format(time.RFC3339)) || !strings.Contains(exchange.command, " verify-runtime ") {
		t.Fatal("host not given the fresh readback deadline", exchange.command)
	}
	// The original path still refuses an expired transfer authorization.
	conn, _, _, _ := runtimeSSH(t, "valid")
	original := access
	original.ExpiresAt = r.ExpiresAt
	if _, err := VerifyRuntime(context.Background(), conn, original, r, receipt); err == nil {
		t.Fatal("legacy readback accepted an expired transfer authorization")
	}
}

func TestRuntimeReadbackRefusesUnpinnedOrUnboundedAccess(t *testing.T) {
	cases := map[string]func(original, access *Request, r *hostoperation.RuntimeTransferRequest, receipt *hostoperation.RuntimeTransferReceipt){
		"user": func(_, a *Request, _ *hostoperation.RuntimeTransferRequest, _ *hostoperation.RuntimeTransferReceipt) {
			a.User = "other"
		},
		"release": func(_, a *Request, _ *hostoperation.RuntimeTransferRequest, _ *hostoperation.RuntimeTransferReceipt) {
			a.ReleaseSHA256 = strings.Repeat("b", 64)
		},
		"host key": func(_, a *Request, _ *hostoperation.RuntimeTransferRequest, _ *hostoperation.RuntimeTransferReceipt) {
			a.HostKey = signer(t).PublicKey()
		},
		"control read": func(o, _ *Request, _ *hostoperation.RuntimeTransferRequest, _ *hostoperation.RuntimeTransferReceipt) {
			o.ControlRead = &ControlReadTarget{}
		},
		"access expired": func(_, a *Request, _ *hostoperation.RuntimeTransferRequest, _ *hostoperation.RuntimeTransferReceipt) {
			a.ExpiresAt = time.Now().UTC().Add(-time.Second).Truncate(time.Second)
		},
		"access too long": func(_, a *Request, _ *hostoperation.RuntimeTransferRequest, _ *hostoperation.RuntimeTransferReceipt) {
			a.ExpiresAt = time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second)
		},
		"original mismatch": func(o, _ *Request, _ *hostoperation.RuntimeTransferRequest, _ *hostoperation.RuntimeTransferReceipt) {
			o.ExpiresAt = o.ExpiresAt.Add(time.Second)
		},
		"receipt after expiry": func(_, _ *Request, r *hostoperation.RuntimeTransferRequest, rc *hostoperation.RuntimeTransferReceipt) {
			rc.RecordedAt = r.ExpiresAt.Add(time.Second)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			conn, access, r, exchanges := runtimeSSH(t, "valid")
			expired := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Second)
			original := access
			original.ExpiresAt = expired
			r.ExpiresAt = expired
			source, _ := hostruntime.SourceDirectory(r.Stack)
			receipt := hostoperation.RuntimeTransferReceipt{Schema: "HostRuntimeStagedV1", RequestSHA256: r.SHA256(), CatalogSHA256: r.CatalogSHA256, SourceDirectory: source, RecordedAt: expired.Add(-2 * time.Minute)}
			change(&original, &access, &r, &receipt)
			if got, err := VerifyRuntimeWithAccess(context.Background(), conn, original, access, r, receipt); err == nil || got != (hostoperation.RuntimeTransferReceipt{}) {
				t.Fatal("unsafe readback access accepted")
			}
			select {
			case exchange := <-exchanges:
				if exchange.command != "" {
					t.Fatal("refused readback reached the host", exchange.command)
				}
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
}
