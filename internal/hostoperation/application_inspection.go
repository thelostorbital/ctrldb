// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ApplicationPairObservation reports both named slots, without deciding which
// is safe to retire. Counts are a single sample and include idle connections.
type ApplicationPairObservation struct {
	Profile      string                           `json:"profile"`
	OriginalA    hostmongo.ApplicationUserState   `json:"originalA"`
	OriginalB    hostmongo.ApplicationUserState   `json:"originalB"`
	A            hostmongo.ApplicationUserState   `json:"a"`
	B            hostmongo.ApplicationUserState   `json:"b"`
	ConnectionsA hostmongo.ApplicationConnections `json:"connectionsA"`
	ConnectionsB hostmongo.ApplicationConnections `json:"connectionsB"`
}

// ApplicationUsersObservation is read-only evidence, never rotation authority.
// OriginalReceiptSHA256 must be pinned independently from controller history.
type ApplicationUsersObservation struct {
	Schema                string                       `json:"schema"`
	AuthorizationSHA256   string                       `json:"authorizationSHA256"`
	ConfigurationSHA256   string                       `json:"configurationSHA256"`
	OriginalReceiptSHA256 string                       `json:"originalReceiptSHA256"`
	Resources             BootResourceIdentity         `json:"resources"`
	Pairs                 []ApplicationPairObservation `json:"pairs"`
	ObservedAt            time.Time                    `json:"observedAt"`
	ValidUntil            time.Time                    `json:"validUntil"`
}

type applicationAccessHistory struct {
	desired host.AccessConfiguration
	receipt AccessReceipt
	digest  string
	records map[string]enrollmentFileRecord
}

// Verify original access at its historical permit window, not as current
// authorization. The caller independently verifies activation and live custody.
func loadApplicationAccessHistory(root *os.Root, proof *SignedBootAuthorization, enrollment map[string]enrollmentFileRecord, expectedSHA string, now time.Time) (applicationAccessHistory, error) {
	fail := func() (applicationAccessHistory, error) { return applicationAccessHistory{}, errAccess }
	if root == nil || proof == nil || !hashPattern.MatchString(expectedSHA) || now.IsZero() || now.Location() != time.UTC || revalidateBootEnrollment(root, enrollment) != nil {
		return fail()
	}
	var enrolled SessionEnrollmentReceipt
	if json.Unmarshal(enrollment["controller-enrollment.result.json"].data, &enrolled) != nil {
		return fail()
	}
	input, err := ParseRunnerInput(enrollment["operation-input.json"].data, enrolled.RecordedAt)
	if err != nil || input.RestoreRehearsal() || input.configuration.Revision() != proof.Configuration().ManifestSHA256 {
		return fail()
	}
	desired, err := host.RenderProvisionedAccess(input.configuration)
	if err != nil {
		return fail()
	}
	h := applicationAccessHistory{desired: desired, digest: expectedSHA, records: map[string]enrollmentFileRecord{}}
	for _, name := range []string{"host.access.protection.json", "host.access.result.json"} {
		before, err := root.Lstat(name)
		if err != nil {
			return fail()
		}
		raw, err := readEnrollmentFile(root, name, 32<<10)
		if err != nil {
			return fail()
		}
		after, err := root.Lstat(name)
		if err != nil || !os.SameFile(before, after) {
			return fail()
		}
		h.records[name] = enrollmentFileRecord{raw, after}
	}
	var evidence struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}
	raw := h.records["host.access.protection.json"].data
	if !decodeAutomationRecord(raw, &evidence) || evidence.Schema != "HostAccessProtectionEvidenceV1" || len(evidence.PublicKey) != ed25519.PublicKeySize || !bytes.Equal(evidence.PublicKey, enrollment["controller-session.pub"].data) {
		return fail()
	}
	var permit AccessProtectionPermit
	var claimed record
	if json.Unmarshal(evidence.Document, &permit) != nil || json.Unmarshal(enrollment[claimName].data, &claimed) != nil || permit.ObservedAt.Before(claimed.CreatedAt) || permit.ValidUntil.After(claimed.Request.ExpiresAt) || permit.ObservedAt.After(proof.grant.IssuedAt) {
		return fail()
	}
	verified, err := VerifyAccessPermit(evidence.PublicKey, evidence.Document, evidence.Signature, permit.ObservedAt)
	if err != nil || permit.ClaimSHA256 != proof.grant.ClaimSHA256 || permit.ManifestSHA256 != proof.Configuration().ManifestSHA256 || permit.ProjectNumber != proof.Configuration().Resources.ProjectNumber {
		return fail()
	}
	raw = h.records["host.access.result.json"].data
	if maintenanceDigest(raw) != expectedSHA || verified.ValidateAccessReceipt(raw, desired, proof.grant.OperationID, true, proof.grant.IssuedAt) != nil || json.Unmarshal(raw, &h.receipt) != nil || h.receipt.CA.SHA256 != claimed.Request.CASHA256 || proof.grant.IssuedAt.After(now) {
		return fail()
	}
	if h.revalidate(root) != nil || revalidateBootEnrollment(root, enrollment) != nil {
		return fail()
	}
	return h, nil
}

func (h applicationAccessHistory) revalidate(root *os.Root) error {
	if root == nil || len(h.records) != 2 || !hashPattern.MatchString(h.digest) {
		return errAccess
	}
	if _, err := root.Lstat("host.access.failed.json"); !os.IsNotExist(err) {
		return errAccess
	}
	for name, saved := range h.records {
		before, err := root.Lstat(name)
		if err != nil || !os.SameFile(saved.identity, before) {
			return errAccess
		}
		raw, err := readEnrollmentFile(root, name, int64(len(saved.data)))
		if err != nil || !bytes.Equal(raw, saved.data) {
			return errAccess
		}
		after, err := root.Lstat(name)
		if err != nil || !os.SameFile(saved.identity, after) {
			return errAccess
		}
	}
	return nil
}

// InspectEnrolledApplicationUsers uses only fixed local database read methods.
// It does not fetch application secret payloads, acquire mutation authority,
// write a journal, create a user, or infer a safe cutover from idle consumers.
func InspectEnrolledApplicationUsers(ctx context.Context, root *os.Root, releaseKey []byte, version, pin, originalReceiptSHA string) (ApplicationUsersObservation, error) {
	fail := func() (ApplicationUsersObservation, error) { return ApplicationUsersObservation{}, errAccess }
	if ctx == nil || ctx.Err() != nil || root == nil || !hashPattern.MatchString(originalReceiptSHA) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	d, err := openEnrolledDatabase(ctx, root, releaseKey, version, pin)
	if err != nil {
		return fail()
	}
	defer d.close()
	if currentBootAuthorized(root, d.activation, d.proof) != nil {
		return fail()
	}
	h, err := loadApplicationAccessHistory(root, d.proof, d.records, originalReceiptSHA, walltime.Now())
	if err != nil {
		return fail()
	}
	pairs, earliest, err := readApplicationPairs(ctx, h, d.id, d.ca, d.password, hostmongo.ObserveApplicationUser, hostmongo.ObserveApplicationConnections, walltime.Now)
	if err != nil || h.revalidate(root) != nil {
		return fail()
	}
	after, err := d.after(ctx)
	now := walltime.Now()
	if err != nil || ctx.Err() != nil || h.revalidate(root) != nil || currentBootAuthorized(root, d.activation, d.proof) != nil {
		return fail()
	}
	until := earliest.Add(time.Minute)
	for _, deadline := range []time.Time{d.before.ValidUntil, after.ValidUntil, now.Add(30 * time.Second)} {
		if deadline.Before(until) {
			until = deadline
		}
	}
	if earliest.Before(d.before.ObservedAt) || after.ObservedAt.Before(pairs[len(pairs)-1].B.ObservedAt) || after.ObservedAt.After(now) || !now.Before(until) {
		return fail()
	}
	return ApplicationUsersObservation{"HostApplicationUsersV1", d.proof.SHA256(), h.desired.SHA256(), h.digest, d.proof.Configuration().Resources, pairs, now, until}, nil
}

func readApplicationPairs(ctx context.Context, h applicationAccessHistory, id hostmongo.Identity, ca []byte, password host.Secret,
	users func(context.Context, hostmongo.Identity, []byte, host.Secret, hostmongo.ApplicationUser) (hostmongo.ApplicationUserState, error),
	connections func(context.Context, hostmongo.Identity, []byte, host.Secret, string) (hostmongo.ApplicationConnections, error), clock func() time.Time,
) ([]ApplicationPairObservation, time.Time, error) {
	fail := func() ([]ApplicationPairObservation, time.Time, error) { return nil, time.Time{}, errAccess }
	profiles := h.desired.Profiles()
	if ctx == nil || ctx.Err() != nil || users == nil || connections == nil || clock == nil || len(profiles) == 0 || len(profiles) != len(h.receipt.Profiles) {
		return fail()
	}
	var result []ApplicationPairObservation
	var earliest time.Time
	for index, p := range profiles {
		original := h.receipt.Profiles[index]
		a := hostmongo.ApplicationUser{Name: p.User, Role: p.Role, Databases: p.Databases, OperationID: original.Identity.OperationID}
		b := hostmongo.ApplicationUser{Name: p.StandbyUser, Role: p.Role, Databases: p.Databases, OperationID: original.Standby.OperationID}
		beforeA, err := users(ctx, id, ca, password, a)
		if err != nil {
			return fail()
		}
		beforeB, err := users(ctx, id, ca, password, b)
		if err != nil {
			return fail()
		}
		countA, err := connections(ctx, id, ca, password, a.Name)
		if err != nil {
			return fail()
		}
		countB, err := connections(ctx, id, ca, password, b.Name)
		if err != nil {
			return fail()
		}
		afterA, err := users(ctx, id, ca, password, a)
		if err != nil {
			return fail()
		}
		afterB, err := users(ctx, id, ca, password, b)
		if err != nil {
			return fail()
		}
		now := clock().UTC()
		if ctx.Err() != nil || !applicationObservedPair(beforeA, afterA, original.Identity, p, now) {
			return fail()
		}
		standby := p
		standby.User = p.StandbyUser
		if !applicationObservedPair(beforeB, afterB, original.Standby, standby, now) || beforeB.ObservedAt.Before(beforeA.ObservedAt) || !applicationConnectionsBound(countA, id, a.Name, beforeB.ObservedAt, countB.StartedAt, now) || !applicationConnectionsBound(countB, id, b.Name, countA.ObservedAt, afterA.ObservedAt, now) || afterB.ObservedAt.Before(afterA.ObservedAt) {
			return fail()
		}
		if earliest.IsZero() {
			earliest = beforeA.ObservedAt
		}
		if now.Before(earliest) || now.Sub(earliest) > time.Minute {
			return fail()
		}
		result = append(result, ApplicationPairObservation{p.Name, original.Identity, original.Standby, afterA, afterB, countA, countB})
	}
	return result, earliest, nil
}

func applicationObservedPair(before, after, original hostmongo.ApplicationUserState, p host.AccessProfile, now time.Time) bool {
	if before.State != "active" && before.State != "authorizationLocked" {
		return false
	}
	if before.UserID != original.UserID || !validAccessIdentity(before, p, original.OperationID, before.State, now.Add(-time.Minute), now.Add(time.Nanosecond), now) || !validAccessIdentity(after, p, original.OperationID, before.State, before.ObservedAt, now.Add(time.Nanosecond), now) {
		return false
	}
	after.ObservedAt = before.ObservedAt
	return before == after
}
func applicationConnectionsBound(c hostmongo.ApplicationConnections, id hostmongo.Identity, user string, lower, upper, now time.Time) bool {
	return c.ReplicaSet == id.ReplicaSet && c.Node == id.MemberDNS && c.User == user && c.AuthDB == "admin" && c.Active >= 0 && c.Active <= 10000 && c.Idle >= 0 && c.Idle <= 10000 && c.Active+c.Idle <= 10000 && reportTime(c.StartedAt, lower, upper.Add(time.Nanosecond), now) && reportTime(c.ObservedAt, c.StartedAt, upper.Add(time.Nanosecond), now)
}
