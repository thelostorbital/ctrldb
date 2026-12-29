// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

var errIAPStream = errors.New("IAP controller stream failed; preserve remote operation state")

// This internal transport capability is not exposed by ReadClient. Its caller
// must separately prove approval, original VM custody and SSH host-key trust.
// A name selected by gcloud is routing information, not incarnation evidence.
type iapTarget struct{ account, project, zone, instance string }

func (t iapTarget) valid() bool {
	return iamHumanAccountPattern.MatchString(t.account) && runProjectPattern.MatchString(t.project) && bootMetadataZonePattern.MatchString(t.zone) && networkNamePattern.MatchString(t.instance)
}
func (t iapTarget) arguments() []string {
	return []string{"compute", "start-iap-tunnel", t.instance, "22", "--listen-on-stdin", "--account=" + t.account, "--project=" + t.project, "--zone=" + t.zone, "--quiet", "--verbosity=error"}
}

type iapStream struct {
	input, output *os.File
	target        iapTarget
	cancel        context.CancelFunc
	done          chan struct{}
	once          sync.Once
	err           error  // immutable after done closes
	exit          string // immutable after done closes
}

// iapExitSummary records how the tunnel process ended, for a failed session's
// outcome: whether gcloud exited on its own (the tunnel dropped under the
// session) or was stopped by CtrlDB, its exit code, how many diagnostic bytes
// it wrote (the bytes themselves are never kept) and when. Attempt 112 lost
// its stream at 10:29:13 with nothing recording which side ended it.
func iapExitSummary(self bool, state *os.ProcessState, stderrBytes int, at time.Time) string {
	how, code := "stopped", -1
	if self {
		how = "exited"
	}
	if state != nil {
		code = state.ExitCode()
	}
	return fmt.Sprintf("%s code=%d stderr-bytes=%d at=%s", how, code, stderrBytes, at.Format(time.RFC3339))
}

// exitSummary is empty until the tunnel process has been reaped.
func (s *iapStream) exitSummary() string {
	select {
	case <-s.done:
		return s.exit
	default:
		return ""
	}
}

func (s *iapStream) Read(p []byte) (int, error)  { return s.output.Read(p) }
func (s *iapStream) Write(p []byte) (int, error) { return s.input.Write(p) }
func (s *iapStream) Close() error {
	if s == nil {
		return nil
	}
	s.once.Do(func() { s.cancel(); _ = s.input.Close(); _ = s.output.Close() })
	<-s.done
	return nil
}
func (s *iapStream) Wait() error         { <-s.done; return s.err }
func (s *iapStream) LocalAddr() net.Addr { return iapAddress("controller-pipe") }
func (s *iapStream) RemoteAddr() net.Addr {
	return iapAddress(s.target.project + "/" + s.target.zone + "/" + s.target.instance + ":22")
}
func (s *iapStream) SetReadDeadline(t time.Time) error  { return s.output.SetReadDeadline(t) }
func (s *iapStream) SetWriteDeadline(t time.Time) error { return s.input.SetWriteDeadline(t) }
func (s *iapStream) SetDeadline(t time.Time) error {
	return errors.Join(s.SetReadDeadline(t), s.SetWriteDeadline(t))
}

type iapAddress string

func (iapAddress) Network() string  { return "iap" }
func (a iapAddress) String() string { return string(a) }

var _ net.Conn = (*iapStream)(nil)

// No remote diagnostic bytes are exposed, retained or hashed. They may contain
// secrets. Overflow cancels the tunnel instead of consuming unbounded output.
type iapDiagnostics struct {
	remaining int
	cancel    context.CancelFunc
}

func (d *iapDiagnostics) Write(p []byte) (int, error) {
	if len(p) > d.remaining {
		d.cancel()
		return 0, errIAPStream
	}
	d.remaining -= len(p)
	return len(p), nil
}
