// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

var errApplicationInspection = errors.New("original application user inspection unavailable or mismatched")

// ApplicationUsersInspection is an immutable, bounded read-only SSH result.
// It cannot issue credentials, change users or authorize consumer cutover.
type ApplicationUsersInspection struct {
	data                   []byte
	observedAt, validUntil time.Time
}

func (v ApplicationUsersInspection) JSON() []byte          { return bytes.Clone(v.data) }
func (v ApplicationUsersInspection) ObservedAt() time.Time { return v.observedAt }
func (v ApplicationUsersInspection) ValidUntil() time.Time { return v.validUntil }
func (v ApplicationUsersInspection) Matches(grant *hostoperation.SignedBootAuthorization, desired host.AccessConfiguration, original hostoperation.AccessReceipt, now time.Time) bool {
	var o hostoperation.ApplicationUsersObservation
	return len(v.data) > 0 && !now.Before(v.observedAt) && now.Before(v.validUntil) && json.Unmarshal(v.data, &o) == nil && o.MatchesOriginal(grant, desired, original, v.observedAt, now)
}

// InspectApplicationUsers takes ownership of conn even on preflight failure.
// The caller supplies checked original history and already journaled SSH access.
// Only a fixed installed read-only command is sent, with no stdin or payload.
func InspectApplicationUsers(ctx context.Context, conn net.Conn, access Request, grant *hostoperation.SignedBootAuthorization, desired host.AccessConfiguration, original hostoperation.AccessReceipt) (ApplicationUsersInspection, error) {
	fail := func() (ApplicationUsersInspection, error) {
		return ApplicationUsersInspection{}, errApplicationInspection
	}
	if conn == nil {
		return fail()
	}
	defer func() { _ = conn.Close() }()
	started := time.Now().UTC()
	if ctx == nil || ctx.Err() != nil || grant == nil || access.ControlRead == nil || access.SessionKeySHA256 != grant.SessionKeySHA256() || access.Stack != grant.Configuration().StackDirectory || access.ReleaseSHA256 != grant.Configuration().BundleSHA256 || access.ExpiresAt.Location() != time.UTC || !started.Before(access.ExpiresAt) || access.ExpiresAt.Sub(started) > 5*time.Minute {
		return fail()
	}
	target := *access.ControlRead
	access.ControlRead = &target
	c := grant.Configuration()
	expected := ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}
	if target != expected || desired.ManifestRevision() != c.ManifestSHA256 || original.Schema != "HostAccessWriteV3" || !original.Complete || original.ConfigurationSHA256 != desired.SHA256() || len(original.Profiles) != len(desired.Profiles()) || len(original.Profiles) == 0 {
		return fail()
	}
	// Freeze slices owned by the caller before network I/O.
	originalRaw, err := json.Marshal(original)
	original = hostoperation.AccessReceipt{}
	if err != nil || json.Unmarshal(originalRaw, &original) != nil {
		return fail()
	}
	sum := sha256.Sum256(originalRaw)
	receiptSHA := hex.EncodeToString(sum[:])
	until := started.Add(time.Minute)
	if access.ExpiresAt.Before(until) {
		until = access.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	command := "/usr/bin/sudo -n -- " + access.Stack + "/.release-" + access.ReleaseSHA256 + "/ctrldb-agent inspect-application-users --stack " + access.Stack + " --session-key-sha256 " + access.SessionKeySHA256 + " --access-receipt-sha256 " + receiptSHA
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return fail()
	}
	defer func() { _ = session.Close() }()
	if session.input.Close() != nil {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(session, 128<<10+1))
	if err != nil || len(raw) > 128<<10 || session.Wait() != nil || ctx.Err() != nil {
		return fail()
	}
	var report hostoperation.ApplicationUsersObservation
	if json.Unmarshal(raw, &report) != nil {
		return fail()
	}
	canonical, err := json.Marshal(report)
	now := time.Now().UTC()
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || !now.Before(until) || !report.MatchesOriginal(grant, desired, original, started, now) {
		return fail()
	}
	if report.ValidUntil.Before(until) {
		until = report.ValidUntil
	}
	return ApplicationUsersInspection{canonical, started, until}, nil
}
