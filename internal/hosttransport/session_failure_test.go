// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

type secretSetupTimeout struct{}

func (secretSetupTimeout) Error() string   { return "sensitive remote diagnostic" }
func (secretSetupTimeout) Timeout() bool   { return true }
func (secretSetupTimeout) Temporary() bool { return false }

type failedHandshakeConn struct {
	net.Conn
	deadline time.Time
}

func (c *failedHandshakeConn) Read([]byte) (int, error) { return 0, secretSetupTimeout{} }
func (c *failedHandshakeConn) SetDeadline(d time.Time) error {
	c.deadline = d
	return c.Conn.SetDeadline(d)
}

func TestSessionSetupFailurePreservesOnlySafeClassification(t *testing.T) {
	conn, r, commands, _ := fixture(t, "echo")
	c := &failedHandshakeConn{Conn: conn}
	started := time.Now()
	session, err := Open(context.Background(), c, r)
	failure := SessionFailure(err)
	if session != nil || !errors.Is(err, errSession) || failure == nil || failure.Stage != "ssh-handshake" || !failure.TimedOut || failure.Canceled {
		t.Fatal("missing safe handshake failure", failure, err)
	}
	if c.deadline.Before(started.Add(19*time.Second)) || c.deadline.After(time.Now().Add(20*time.Second)) {
		t.Fatal("setup deadline changed", c.deadline)
	}
	raw, _ := json.Marshal(failure)
	if strings.Contains(string(raw)+err.Error(), "sensitive") {
		t.Fatal("remote diagnostic leaked")
	}
	failure.Stage = "modified"
	if SessionFailure(err).Stage != "ssh-handshake" {
		t.Fatal("diagnostic aliases internal error")
	}
	select {
	case <-commands:
		t.Fatal("failed handshake dispatched remote command")
	default:
	}
}

func TestSessionSetupRemoteStartRefusalHasDistinctPhase(t *testing.T) {
	conn, r, _, _ := fixture(t, "reject")
	session, err := Open(context.Background(), conn, r)
	failure := SessionFailure(err)
	if session != nil || failure == nil || failure.Stage != "remote-start" || failure.TimedOut || failure.Canceled {
		t.Fatal("remote refusal classification", failure, err)
	}
}

func TestSessionFailureClassifiesCancellationWithoutRetainingCause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := setupFailure(ctx, "ssh-channel", errors.New("sensitive provider text"))
	f := SessionFailure(errors.Join(errBootstrap, err))
	if f == nil || !f.Canceled || f.TimedOut || f.Stage != "ssh-channel" || strings.Contains(err.Error(), "sensitive") {
		t.Fatal("cancellation classification", f, err)
	}
	if SessionFailure(errBootstrap) != nil {
		t.Fatal("invented setup diagnostic")
	}
}

func TestBootstrapPreservesSafeSetupFailureWithoutSuccessReceipt(t *testing.T) {
	program, archive, key, digest := bootstrapPayload(t)
	conn, r, _, _ := bootstrapSSH(t, digest, "success")
	r.BootstrapSHA256 = bootstrapDigest(program)
	journal := &bootstrapJournal{}
	out, err := InstallBootstrap(context.Background(), dialed(t, &failedHandshakeConn{Conn: conn}), r, program, archive, key, journal)
	f := SessionFailure(err)
	if !errors.Is(err, errBootstrap) || f == nil || f.Stage != "ssh-handshake" || !f.TimedOut || !out.DispatchAttempted || out.Receipt != nil || out.Refusal != nil || journal.results != 0 {
		t.Fatal("bootstrap lost failure or claimed success", f, out, err)
	}
}
