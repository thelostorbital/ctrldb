// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hosttransport carries the controller protocol over an authenticated
// SSH connection. The caller must supply an IAP stream, original VM custody,
// an independently obtained host key, and a scoped OS Login signer. This layer
// neither establishes cloud ownership nor issues controller admissions.
package hosttransport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"golang.org/x/crypto/ssh"
)

// MaxConnectionLifetime is the longest any authenticated host connection may
// claim: a VM restart's open stream or one host initialization session.
const MaxConnectionLifetime = max(vmmaintenance.MaxRestartDuration, hostsession.MaxDuration)

var errSession = errors.New("authenticated host transport failed; preserve operation state")
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,63}$`)

type Request struct {
	User, Stack, ReleaseSHA256, SessionKeySHA256 string
	HostKey                                      ssh.PublicKey
	Signer                                       ssh.Signer
	ExpiresAt                                    time.Time
	ControlRead                                  *ControlReadTarget
}

type Session struct {
	input  io.WriteCloser
	output io.Reader
	conn   net.Conn
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
	err    error // published by closing done
	// exit is the remote command's exit status, or -1 when it ended without
	// one (signal, transport failure, cancellation); published by done.
	exit int
}

// Dial opens the pinned host connection for one dispatch. The dispatch
// functions call it only after their durable pre-dispatch record and its
// provider revalidation: at live provider speed that revalidation takes one to
// two minutes, longer than a host's sshd waits for an unauthenticated
// connection (LoginGraceTime, 120 s by default), so the connection must not be
// open while it runs. The caller owns nothing after a successful Dial.
type Dial func(context.Context) (net.Conn, error)

// dialHost opens the dispatch connection; the error names this step.
func dialHost(ctx context.Context, dial Dial, base error) (net.Conn, error) {
	conn, err := dial(ctx)
	if err != nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, fmt.Errorf("%w (refused at host connection)", base)
	}
	return conn, nil
}

// hostProbeTime bounds one probe connection.
const hostProbeTime = 20 * time.Second

// ProbeHost reports whether one connection reaches the host's SSH server: it
// reads the version line that a server sends first, then closes. It sends
// nothing, signs in to nothing and proves no identity, so a caller may repeat
// it. A relay can accept a tunnel and still drop it before the host.
func ProbeHost(ctx context.Context, dial Dial) error {
	if ctx == nil || ctx.Err() != nil || dial == nil {
		return errSession
	}
	conn, err := dialHost(ctx, dial, errSession)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if conn.SetReadDeadline(time.Now().Add(hostProbeTime)) != nil {
		return errSession
	}
	// RFC 4253, section 4.2: the line has at most 255 characters.
	line := make([]byte, 0, 255)
	for one := make([]byte, 1); len(line) < cap(line); {
		if _, err := io.ReadFull(conn, one); err != nil {
			return errSession
		}
		if line = append(line, one[0]); one[0] == '\n' {
			if bytes.HasPrefix(line, []byte("SSH-2.0-")) {
				return nil
			}
			return errSession
		}
	}
	return errSession
}

// Open takes ownership of conn even on failure. It requests no PTY, forwarding,
// agent access, or user-controlled remote command. SSH host trust is exact-key
// equality, never TOFU. A successful SSH exit is only transport completion.
func Open(parent context.Context, conn net.Conn, r Request) (*Session, error) {
	command := "/usr/bin/sudo -n -- " + r.Stack + "/.release-" + r.ReleaseSHA256 + "/ctrldb-agent run-session --stack " + r.Stack + " --session-key-sha256 " + r.SessionKeySHA256
	return openCommand(parent, conn, r, command)
}

// openCommand is private: only the fixed protocol and installer commands below
// may use this authenticated transport. Request validation precedes dispatch.
func openCommand(parent context.Context, conn net.Conn, r Request, command string) (*Session, error) {
	if conn == nil {
		return nil, errSession
	}
	good := false
	defer func() {
		if !good {
			_ = conn.Close()
		}
	}()
	now := time.Now()
	if parent == nil || parent.Err() != nil || !userPattern.MatchString(r.User) || filepath.Dir(r.Stack) != "/opt" || filepath.Clean(r.Stack) != r.Stack || !hostlayout.ValidStackName(filepath.Base(r.Stack)) || !digestPattern.MatchString(r.ReleaseSHA256) || !digestPattern.MatchString(r.SessionKeySHA256) || r.HostKey == nil || r.Signer == nil || r.ExpiresAt.Location() != time.UTC || !now.Before(r.ExpiresAt) || r.ExpiresAt.Sub(now) > MaxConnectionLifetime {
		return nil, errSession
	}
	if cert, ok := r.Signer.PublicKey().(*ssh.Certificate); ok && validateLoginCertificate(cert, r.User, now) != nil {
		return nil, errSession
	}
	if r.ControlRead != nil {
		var err error
		command, err = controlReadCommand(r, command)
		if err != nil {
			return nil, err
		}
	}
	// Snapshot trust bytes: callbacks must not depend on a mutable caller slice.
	hostKey := bytes.Clone(r.HostKey.Marshal())
	pinnedKey, err := ssh.ParsePublicKey(hostKey)
	if err != nil {
		return nil, errSession
	}
	ctx, cancel := context.WithDeadline(parent, r.ExpiresAt)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		if !good {
			cancel()
			stop()
		}
	}()
	deadline := now.Add(20 * time.Second)
	if r.ExpiresAt.Before(deadline) {
		deadline = r.ExpiresAt
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, setupFailure(ctx, "setup-deadline", err)
	}
	// Negotiate the pinned key type instead of another key offered by the VM.
	algorithms := []string{pinnedKey.Type()}
	if pinnedKey.Type() == ssh.KeyAlgoRSA {
		algorithms = []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	}
	cfg := &ssh.ClientConfig{HostKeyAlgorithms: algorithms, User: r.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(r.Signer)}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if key == nil || !bytes.Equal(key.Marshal(), hostKey) {
			return errSession
		}
		return nil
	}}
	wire, channels, requests, err := ssh.NewClientConn(conn, "ctrldb-iap-host", cfg)
	if err != nil {
		return nil, setupFailure(ctx, "ssh-handshake", err)
	}
	client := ssh.NewClient(wire, channels, requests)
	remote, err := client.NewSession()
	if err != nil {
		return nil, setupFailure(ctx, "ssh-channel", err)
	}
	input, err := remote.StdinPipe()
	if err != nil {
		return nil, setupFailure(ctx, "stdin-pipe", err)
	}
	output, err := remote.StdoutPipe()
	if err != nil {
		return nil, setupFailure(ctx, "stdout-pipe", err)
	}
	remote.Stderr = &limitedDiagnostics{cancel: cancel}
	if err := remote.Start(command); err != nil {
		return nil, setupFailure(ctx, "remote-start", err)
	}
	if ctx.Err() != nil {
		return nil, setupFailure(ctx, "setup-context", ctx.Err())
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, setupFailure(ctx, "clear-deadline", err)
	}
	session := &Session{input: input, output: output, conn: conn, cancel: cancel, done: make(chan struct{})}
	go func() {
		result := remote.Wait()
		session.exit = -1
		var exited *ssh.ExitError
		if result == nil {
			session.exit = 0
		} else if errors.As(result, &exited) {
			session.exit = exited.ExitStatus()
		}
		if result != nil || ctx.Err() != nil {
			session.err = errSession
		}
		_ = remote.Close()
		_ = client.Close()
		cancel()
		stop()
		close(session.done)
	}()
	good = true
	return session, nil
}
func (s *Session) Read(p []byte) (int, error)  { return s.output.Read(p) }
func (s *Session) Write(p []byte) (int, error) { return s.input.Write(p) }
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	s.once.Do(func() { s.cancel(); _ = s.conn.Close() })
	<-s.done
	return nil
}
func (s *Session) Wait() error {
	if s == nil {
		return errSession
	}
	<-s.done
	return s.err
}

// ExitStatus waits for the command and returns its exit status, or -1 when it
// ended without one. It carries no remote diagnostic text.
func (s *Session) ExitStatus() int {
	if s == nil {
		return -1
	}
	<-s.done
	return s.exit
}

type limitedDiagnostics struct {
	n      int
	cancel context.CancelFunc
}

func (w *limitedDiagnostics) Write(p []byte) (int, error) {
	w.n += len(p)
	if w.n > 64<<10 {
		w.cancel()
		return 0, errSession
	}
	// Diagnostics may contain remote secrets; never retain or return them.
	return len(p), nil
}
