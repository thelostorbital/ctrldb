// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// RunnerSession joins the original enrollment, listener and systemd invocation.
// Closing disconnects the runner; it never stops/removes a unit or clears claims.
type RunnerSession struct {
	conn     net.Conn
	listener *ControllerListener
	manager  *hostsystemd.Client
	running  *hostsystemd.RunningRunner
}

func (s *RunnerSession) Connection() net.Conn {
	if s == nil {
		return nil
	}
	return s.conn
}
func (s *RunnerSession) Context() context.Context {
	if s == nil || s.listener == nil {
		return nil
	}
	return s.listener.ctx
}
func (s *RunnerSession) Close() {
	if s != nil {
		if s.conn != nil {
			_ = s.conn.Close()
		}
		if s.listener != nil {
			s.listener.Close()
		}
		if s.manager != nil {
			s.manager.Close()
		}
	}
}

// StartEnrolledRunner is the concrete native path. Enrollment and release pins
// come from the authenticated operator invocation, never a transport frame.
func StartEnrolledRunner(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (*RunnerSession, error) {
	if ctx == nil || ctx.Err() != nil || root == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errControllerChannel
	}
	raw, err := readEnrollmentFile(root, "operation-input.json", 2<<20)
	if err != nil {
		return nil, errControllerChannel
	}
	input, err := ParseRunnerInput(raw, walltime.Now())
	if err != nil || root.Name() != input.StackDirectory() {
		return nil, errControllerChannel
	}
	listener, err := input.ListenController(ctx, root, releaseKey, version, pin)
	if err != nil {
		return nil, errControllerChannel
	}
	session := &RunnerSession{listener: listener}
	good := false
	defer func() {
		if !good {
			session.Close()
		}
	}()
	manager, err := hostsystemd.Open(listener.ctx)
	if err != nil {
		return nil, errControllerChannel
	}
	session.manager = manager
	spec, err := hostsystemd.NewRunnerSpec(input.StackDirectory(), input.BundleSHA256(), pin, input.input.Request.OperationID, input.input.Request.ExpiresAt, walltime.Now())
	if err != nil {
		return nil, errControllerChannel
	}
	launch, err := manager.DiscoverRunner(listener.ctx, spec)
	if err != nil {
		return nil, errControllerChannel
	}
	client := metadataClient()
	defer client.CloseIdleConnections()
	authority := &runnerStartAuthority{listener: listener, input: input, releaseKey: bytes.Clone(releaseKey), version: version, pin: pin, spec: spec, client: client, records: map[string]enrollmentFileRecord{}}
	running, err := launch.Start(listener.ctx, authority)
	if err != nil {
		return nil, errControllerChannel
	}
	session.running = running
	if running.Revalidate(listener.ctx) != nil {
		return nil, errControllerChannel
	}
	conn, err := listener.AcceptRunner(listener.ctx, running.Receipt().MainPID)
	if err != nil {
		return nil, errControllerChannel
	}
	session.conn = conn
	if running.Revalidate(listener.ctx) != nil || authority.Revalidate(listener.ctx) != nil {
		return nil, errControllerChannel
	}
	good = true
	return session, nil
}

type runnerStartAuthority struct {
	listener     *ControllerListener
	input        ValidatedRunnerInput
	releaseKey   []byte
	version, pin string
	spec         hostsystemd.RunnerSpec
	client       *http.Client
	manager      string
	intentAt     time.Time
	queued       *hostsystemd.RunnerStartReceipt
	records      map[string]enrollmentFileRecord
}

var runnerInvocation = regexp.MustCompile(`^[0-9a-f]{32}$`)

func fmtRunnerJob(id uint32) string {
	return "/org/freedesktop/systemd1/job/" + strconv.FormatUint(uint64(id), 10)
}

var runnerManagerName = regexp.MustCompile(`^:[0-9]+\.[0-9]+$`)

func (a *runnerStartAuthority) Revalidate(ctx context.Context) error {
	if a == nil || ctx == nil || ctx.Err() != nil || a.listener.check() != nil {
		return errControllerChannel
	}
	root := a.listener.root
	raw, err := readEnrollmentFile(root, "operation-input.json", 2<<20)
	if err != nil || !bytes.Equal(raw, a.input.data) {
		return errControllerChannel
	}
	key, err := readEnrollmentFile(root, "controller-session.pub", 32)
	sum := sha256.Sum256(key)
	if err != nil || len(key) != 32 || hex.EncodeToString(sum[:]) != a.pin {
		return errControllerChannel
	}
	intent, err := readEnrollmentFile(root, "controller-enrollment.intent.json", 4096)
	if err != nil {
		return errControllerChannel
	}
	result, err := readEnrollmentFile(root, "controller-enrollment.result.json", 4096)
	if err != nil || a.input.VerifyEnrollment(intent, result, a.pin, walltime.Now()) != nil {
		return errControllerChannel
	}
	bundle, err := hostinstall.Inspect(ctx, root, a.releaseKey)
	if err != nil || bundle.Version() != a.version || bundle.Digest() != a.input.BundleSHA256() || verifyHostIdentity(ctx, a.client, a.input.input.Request) != nil {
		return errControllerChannel
	}
	if _, err := root.Lstat(claimName); !errors.Is(err, os.ErrNotExist) {
		return errControllerChannel
	}
	return a.checkRecords()
}
func (a *runnerStartAuthority) checkRecords() error {
	if a == nil || a.listener == nil || a.listener.root == nil {
		return errControllerChannel
	}
	for name, record := range a.records {
		identity, err := a.listener.root.Lstat(name)
		if err != nil || !os.SameFile(record.identity, identity) {
			return errControllerChannel
		}
		data, err := readEnrollmentFile(a.listener.root, name, 8192)
		if err != nil || !bytes.Equal(data, record.data) {
			return errControllerChannel
		}
	}
	return nil
}
func (a *runnerStartAuthority) write(ctx context.Context, name string, value any) error {
	if ctx == nil || ctx.Err() != nil || a.checkRecords() != nil {
		return errControllerChannel
	}
	data, err := json.Marshal(value)
	if err != nil || len(data) > 8192 {
		return errControllerChannel
	}
	identity, err := writeEnrollmentFileIdentity(a.listener.root, name, data)
	if err != nil {
		return errControllerChannel
	}
	a.records[name] = enrollmentFileRecord{bytes.Clone(data), identity}
	return nil
}
func (a *runnerStartAuthority) BeforeRunner(ctx context.Context, digest, manager, unit string) error {
	if a.Revalidate(ctx) != nil || digest != a.spec.SHA256() || unit != a.spec.Unit() || !runnerManagerName.MatchString(manager) || a.manager != "" {
		return errControllerChannel
	}
	for _, name := range []string{"runner-start.intent.json", "runner-start.queued.json", "runner-start.result.json"} {
		if _, err := a.listener.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return errControllerChannel
		}
	}
	now := walltime.Now()
	intent := struct {
		Schema       string    `json:"schema"`
		OperationID  string    `json:"operationId"`
		RunnerSHA256 string    `json:"runnerSHA256"`
		Manager      string    `json:"manager"`
		Unit         string    `json:"unit"`
		RecordedAt   time.Time `json:"recordedAt"`
		ExpiresAt    time.Time `json:"expiresAt"`
	}{"HostRunnerStartIntentV1", a.input.input.Request.OperationID, digest, manager, unit, now, a.input.input.Request.ExpiresAt}
	if a.write(ctx, "runner-start.intent.json", intent) != nil {
		return errControllerChannel
	}
	a.manager = manager
	a.intentAt = now
	return nil
}
func (a *runnerStartAuthority) validReceipt(r hostsystemd.RunnerStartReceipt) bool {
	return a != nil && a.manager != "" && r.Schema == "HostRunnerStartV1" && r.Manager == a.manager && r.RunnerSHA256 == a.spec.SHA256() && r.Unit == a.spec.Unit() && r.JobID > 0 && r.JobPath == fmtRunnerJob(r.JobID) && !r.ObservedAt.IsZero() && !r.ObservedAt.Before(a.intentAt) && r.ObservedAt.Location() == time.UTC && !r.ObservedAt.After(walltime.Now())
}
func (a *runnerStartAuthority) RecordRunnerQueued(ctx context.Context, r hostsystemd.RunnerStartReceipt) error {
	if !a.validReceipt(r) || a.queued != nil || r.Result != "" || r.RunningVerified || r.MainPID != 0 || r.InvocationID != "" {
		return errControllerChannel
	}
	if a.write(ctx, "runner-start.queued.json", r) != nil {
		return errControllerChannel
	}
	copy := r
	a.queued = &copy
	return nil
}
func (a *runnerStartAuthority) RecordRunnerCompleted(ctx context.Context, r hostsystemd.RunnerStartReceipt) error {
	if !a.validReceipt(r) || a.queued == nil || r.JobID != a.queued.JobID || r.JobPath != a.queued.JobPath || r.ObservedAt.Before(a.queued.ObservedAt) {
		return errControllerChannel
	}
	switch r.Result {
	case "done", "canceled", "timeout", "failed", "dependency", "skipped":
	default:
		return errControllerChannel
	}
	if r.RunningVerified {
		if r.Result != "done" || r.MainPID <= 1 || !runnerInvocation.MatchString(r.InvocationID) || r.InvocationID == "00000000000000000000000000000000" {
			return errControllerChannel
		}
	} else if r.MainPID != 0 || r.InvocationID != "" {
		return errControllerChannel
	}
	return a.write(ctx, "runner-start.result.json", r)
}
