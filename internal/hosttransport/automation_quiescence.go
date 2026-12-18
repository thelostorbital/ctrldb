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
)

var errAutomationQuiescence = errors.New("host automation quiescence unavailable; preserve ownership and investigate")

// AutomationQuiescenceInspection comes only from a fresh pinned SSH command.
// It cannot recreate cloud ownership. A preview may use it as a short-lived
// read-only input; execution must repeat it while continuously owning the
// environment lock.
type AutomationQuiescenceInspection struct {
	report                 hostoperation.AutomationQuiescenceObservation
	observedAt, validUntil time.Time
}

func (v AutomationQuiescenceInspection) Matches(grant *hostoperation.SignedBootAuthorization, storageSHA string, now time.Time) bool {
	return grant != nil && digestPattern.MatchString(storageSHA) && !v.observedAt.IsZero() && !now.Before(v.observedAt) && now.Before(v.validUntil) && validAutomationQuiescenceReport(v.report, grant, storageSHA, v.observedAt, now)
}
func (v AutomationQuiescenceInspection) ObservedAt() time.Time { return v.observedAt }
func (v AutomationQuiescenceInspection) ValidUntil() time.Time { return v.validUntil }
func (v AutomationQuiescenceInspection) JSON() []byte          { raw, _ := json.Marshal(v.report); return raw }
func (v AutomationQuiescenceInspection) RecordsSHA256() string { return v.report.RecordsSHA256 }
func (v AutomationQuiescenceInspection) CompletedRuns() int    { return v.report.CompletedRuns }

func validAutomationQuiescenceReport(r hostoperation.AutomationQuiescenceObservation, grant *hostoperation.SignedBootAuthorization, storageSHA string, started, now time.Time) bool {
	if grant == nil {
		return false
	}
	c := grant.Configuration()
	return r.Schema == "HostAutomationQuiescenceV1" && r.AuthorizationSHA256 == grant.SHA256() && r.Control == c.Control && r.Resources == c.Resources && r.StorageConfigurationSHA256 == storageSHA && digestPattern.MatchString(r.RecordsSHA256) && r.CompletedRuns >= 0 && r.CompletedRuns <= 16384/3 && r.ObservedAt.Location() == time.UTC && r.ValidUntil.Location() == time.UTC && !r.ObservedAt.Before(started) && !r.ObservedAt.After(now) && now.Before(r.ValidUntil) && r.ValidUntil.Sub(r.ObservedAt) <= 30*time.Second
}

// InspectAutomationQuiescence owns conn even on failure. The command is fixed,
// takes no stdin, cannot stop/start services, and cannot write a backup command.
// The supplied signed grant is historical identity evidence; it is not renewed
// activation or operation authority.
func InspectAutomationQuiescence(ctx context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, storageSHA string) (AutomationQuiescenceInspection, error) {
	fail := func() (AutomationQuiescenceInspection, error) {
		return AutomationQuiescenceInspection{}, errAutomationQuiescence
	}
	if conn == nil {
		return fail()
	}
	defer func() { _ = conn.Close() }()
	started := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || grant == nil || !digestPattern.MatchString(grant.SHA256()) || !digestPattern.MatchString(storageSHA) || access.SessionKeySHA256 != grant.SessionKeySHA256() || access.Stack != grant.Configuration().StackDirectory || access.ReleaseSHA256 != grant.Configuration().BundleSHA256 {
		return fail()
	}
	until := started.Add(time.Minute)
	if access.ExpiresAt.Before(until) {
		until = access.ExpiresAt
	}
	if !started.Before(until) {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	command := "/usr/bin/sudo -n -- " + access.Stack + "/.release-" + access.ReleaseSHA256 + "/ctrldb-agent inspect-automation-quiescence --stack " + access.Stack + " --session-key-sha256 " + access.SessionKeySHA256
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return fail()
	}
	defer func() { _ = session.Close() }()
	if session.input.Close() != nil {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(session, 16385))
	if err != nil || len(raw) > 16384 || session.Wait() != nil || ctx.Err() != nil {
		return fail()
	}
	var report hostoperation.AutomationQuiescenceObservation
	if json.Unmarshal(raw, &report) != nil {
		return fail()
	}
	canonical, err := json.Marshal(report)
	now := time.Now().UTC()
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || now.Before(started) || !now.Before(until) || !validAutomationQuiescenceReport(report, grant, storageSHA, started, now) {
		return fail()
	}
	if report.ValidUntil.Before(until) {
		until = report.ValidUntil
	}
	return AutomationQuiescenceInspection{report, started, until}, nil
}
