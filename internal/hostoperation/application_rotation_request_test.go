// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func rotationReviewFixture(t *testing.T) (*os.Root, *SignedBootAuthorization, map[string]enrollmentFileRecord, applicationAccessHistory, ApplicationRotationReview) {
	t.Helper()
	root, proof, records, digest, historicalNow := applicationHistoryFixture(t)
	h, err := loadApplicationAccessHistory(root, proof, records, digest, historicalNow)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := h.desired.Profiles()[0]
	original := h.receipt.Profiles[0]
	a, b := original.Identity, original.Standby
	a.ObservedAt = now.Add(-time.Millisecond)
	b.ObservedAt = a.ObservedAt
	count := func(user string) hostmongo.ApplicationConnections {
		return hostmongo.ApplicationConnections{ReplicaSet: proof.Configuration().ReplicaSet, Node: proof.Configuration().MemberDNS, User: user, AuthDB: "admin", StartedAt: now.Add(-2 * time.Millisecond), ObservedAt: now.Add(-2 * time.Millisecond)}
	}
	o := ApplicationUsersObservation{"HostApplicationUsersV1", proof.SHA256(), h.desired.SHA256(), digest, proof.Configuration().Resources, []ApplicationPairObservation{{p.Name, original.Identity, original.Standby, a, b, count(a.User), count(b.User)}}, now, now.Add(30 * time.Second)}
	review := ApplicationRotationReview{Schema: "ApplicationRotationReviewV1", Account: "owner@example.invalid", Environment: proof.Configuration().Control.Environment, OperationID: "op-aaaaaaaaaaaaaaaa", ApplyOperationID: proof.grant.OperationID, ApplyCompletionSHA256: strings.Repeat("1", 64), EnrollmentSHA256: maintenanceDigest(records["controller-enrollment.result.json"].data), Profile: p.Name, ActiveUser: p.User, StandbyUser: p.StandbyUser, Secret: p.Secret, SecretMetadataSHA256: strings.Repeat("2", 64), ProtectionSHA256: strings.Repeat("3", 64), Observation: o, CreatedAt: now, ValidUntil: now.Add(20 * time.Minute)}
	return root, proof, records, h, review
}

func rotationRequestFixture(t *testing.T, v ApplicationRotationReview) ApplicationRotationRequest {
	t.Helper()
	rawReview, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	digest := maintenanceDigest(rawReview)
	raw := maintenanceHeldFixture(v.CreatedAt, v.CreatedAt, 1, strings.Repeat("3", 32))
	replace := func(name, value string) {
		encoded, _ := json.Marshal(value)
		pattern := regexp.MustCompile(`"` + name + `":"[^"]*"`)
		raw = pattern.ReplaceAll(raw, append([]byte(`"`+name+`":`), encoded...))
	}
	for name, value := range map[string]string{"project": v.Observation.Resources.Project, "environment": v.Environment, "workflowId": domain.ApplicationRotationWorkflowID, "operationId": v.OperationID, "account": v.Account, "planId": "plan-" + digest[:16], "planDocumentSha256": digest, "authorizationValidUntil": v.ValidUntil.Format(time.RFC3339Nano), "recordSha256": ""} {
		replace(name, value)
	}
	replace("recordSha256", maintenanceDigest(raw))
	held, err := hostlock.ParseHeld(raw, v.Observation.Resources.Project, v.Environment, v.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	return ApplicationRotationRequest{"HostApplicationRotationRequestV1", v, strings.Repeat("d", 64), held.AcquisitionSHA256(), raw, "999", v.CreatedAt, v.CreatedAt.Add(time.Minute)}
}
func rotationRequestBytes(t *testing.T, r ApplicationRotationRequest) []byte {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestApplicationRotationRequestBindsReviewAndOriginalHistory(t *testing.T) {
	for _, fault := range []string{"none", "reverse", "enrollment", "authorization", "configuration", "receipt", "resource", "original-uuid", "current-uuid", "owner", "digest", "stale-user", "count-node", "count-user", "count-time", "standby-in-use"} {
		t.Run(fault, func(t *testing.T) {
			_, proof, records, h, v := rotationReviewFixture(t)
			switch fault {
			case "reverse":
				v.ActiveUser, v.StandbyUser = v.StandbyUser, v.ActiveUser
				v.Observation.Pairs[0].A.State = "authorizationLocked"
				v.Observation.Pairs[0].B.State = "active"
			case "enrollment":
				v.EnrollmentSHA256 = strings.Repeat("f", 64)
			case "authorization":
				v.Observation.AuthorizationSHA256 = strings.Repeat("f", 64)
			case "configuration":
				v.Observation.ConfigurationSHA256 = strings.Repeat("f", 64)
			case "receipt":
				v.Observation.OriginalReceiptSHA256 = strings.Repeat("f", 64)
			case "resource":
				v.Observation.Resources.InstanceID = "999999"
			case "original-uuid":
				v.Observation.Pairs[0].OriginalA.UserID = strings.Repeat("f", 32)
			case "current-uuid":
				v.Observation.Pairs[0].A.UserID = strings.Repeat("f", 32)
			case "owner":
				v.Observation.Pairs[0].B.OperationID = "op-ffffffffffffffff"
			case "digest":
				v.Observation.Pairs[0].A.DocumentSHA256 = "bad"
			case "stale-user":
				v.Observation.Pairs[0].A.ObservedAt = v.CreatedAt.Add(-61 * time.Second)
			case "count-node":
				v.Observation.Pairs[0].ConnectionsB.Node = "foreign.internal"
			case "count-user":
				v.Observation.Pairs[0].ConnectionsB.User = v.ActiveUser
			case "count-time":
				v.Observation.Pairs[0].ConnectionsB.ObservedAt = v.CreatedAt.Add(time.Second)
			case "standby-in-use":
				v.Observation.Pairs[0].ConnectionsB.Idle = 1
			}
			parsed, err := ParseApplicationRotationRequest(rotationRequestBytes(t, rotationRequestFixture(t, v)), v.CreatedAt)
			if err != nil {
				t.Fatal(err)
			}
			want := fault == "none" || fault == "reverse"
			if parsed.matchesHistory(proof, records, h) != want {
				t.Fatal("history binding", fault)
			}
		})
	}
}

func TestApplicationRotationRequestRejectsAmbiguityExpiryAndDifferentLock(t *testing.T) {
	_, _, _, _, v := rotationReviewFixture(t)
	base := rotationRequestFixture(t, v)
	raw := rotationRequestBytes(t, base)
	for _, fault := range []string{"schema", "approval", "acquisition", "generation", "review-change", "future", "expired", "long", "observation-expired", "both-active", "same-slot", "zero-protection", "unknown-field", "duplicate-field", "trailing", "case", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			var r ApplicationRotationRequest
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "schema":
				r.Schema = "future"
			case "approval":
				r.ApprovalSHA256 = strings.Repeat("f", 64)
			case "acquisition":
				r.AcquisitionSHA256 = strings.Repeat("f", 64)
			case "generation":
				r.LockGeneration = "0999"
			case "review-change":
				r.Review.SecretMetadataSHA256 = strings.Repeat("e", 64)
			case "future":
				r.IssuedAt = v.CreatedAt.Add(time.Second)
			case "expired":
				r.ValidUntil = v.CreatedAt
			case "long":
				r.ValidUntil = v.CreatedAt.Add(3 * time.Minute)
			case "observation-expired":
				r.Review.Observation.ValidUntil = v.CreatedAt
			case "both-active":
				r.Review.Observation.Pairs[0].B.State = "active"
			case "same-slot":
				r.Review.StandbyUser = r.Review.ActiveUser
			case "zero-protection":
				r.Review.ProtectionSHA256 = strings.Repeat("0", 64)
			}
			bad := rotationRequestBytes(t, r)
			switch fault {
			case "unknown-field":
				bad = append([]byte(`{"unknown":true,`), bad[1:]...)
			case "duplicate-field":
				bad = append([]byte(`{"schema":"HostApplicationRotationRequestV1",`), bad[1:]...)
			case "trailing":
				bad = append(bad, '\n')
			case "case":
				bad = bytes.Replace(bad, []byte(`"review":`), []byte(`"Review":`), 1)
			case "oversize":
				bad = bytes.Repeat([]byte("x"), MaxApplicationRotationRequestBytes+1)
			}
			got, err := ParseApplicationRotationRequest(bad, v.CreatedAt)
			if err != ErrApplicationRotationRequest || got.SHA256() != "" {
				t.Fatal("invalid request accepted", fault, err)
			}
		})
	}
	got, err := ParseApplicationRotationRequest(raw, v.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = '!'
	base.Lock[0] = '!'
	base.Review.Observation.Pairs[0].Profile = "changed"
	if !got.fresh(v.CreatedAt) || got.request.Review.Observation.Pairs[0].Profile != v.Profile {
		t.Fatal("caller aliases request")
	}
	if got.fresh(got.request.ValidUntil) || (ParsedApplicationRotationRequest{}).fresh(v.CreatedAt) {
		t.Fatal("invalid freshness")
	}
}

func rotationActivationFixture(t *testing.T, root *os.Root, proof *SignedBootAuthorization) {
	t.Helper()
	units, err := grantAutomation(proof.Configuration(), proof.SessionKeySHA256())
	if err != nil {
		t.Fatal(err)
	}
	r := hostsystemd.AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: units.SHA256(), Manager: ":1.42", Written: []string{}, Changes: []hostsystemd.UnitFileChange{}, Started: []string{}, ObservedAt: proof.grant.IssuedAt}
	write := func(name string) {
		t.Helper()
		if err := writeStageRecord(root, name, activationAutomationRecord{"HostActivationAutomationV1", proof.grant.ClaimSHA256, proof.SHA256(), r}); err != nil {
			t.Fatal(err)
		}
	}
	write("activation.automation.intent.json")
	r.Written = units.Names()
	write("activation.automation.01.json")
	for _, name := range units.Enabled() {
		dir := "timers.target.wants"
		if strings.HasSuffix(name, "-boot.service") {
			dir = "multi-user.target.wants"
		}
		r.Changes = append(r.Changes, hostsystemd.UnitFileChange{Type: "symlink", Source: filepath.Join("/etc/systemd/system", name), Path: filepath.Join("/etc/systemd/system", dir, name)})
	}
	slices.SortFunc(r.Changes, func(a, b hostsystemd.UnitFileChange) int { return strings.Compare(a.Path, b.Path) })
	r.ReplyAccepted = true
	write("activation.automation.02.json")
	r.Started = units.Timers()
	write("activation.automation.03.json")
	r.Verified = true
	write("activation.automation.04.json")
	if err := writeStageRecord(root, activationBootName, activationBootRecord{"HostActivationBootV1", proof.grant.ClaimSHA256, proof.SHA256(), priorBootID, proof.grant.IssuedAt}); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationRotationRequestReadsOriginalLockWithoutMutation(t *testing.T) {
	for _, fault := range []string{"none", "activation", "receipt", "enrollment", "denied", "bucket replacement", "generation changes", "wrong checksum", "canceled during", "receipt-after-read", "failed-after-read"} {
		t.Run(fault, func(t *testing.T) {
			root, proof, _, _, v := rotationReviewFixture(t)
			rotationActivationFixture(t, root, proof)
			r, err := ParseApplicationRotationRequest(rotationRequestBytes(t, rotationRequestFixture(t, v)), v.CreatedAt)
			if err != nil {
				t.Fatal(err)
			}
			local := fault == "activation" || fault == "receipt" || fault == "enrollment"
			if local {
				name := "activation.automation.04.json"
				if fault == "receipt" {
					name = "host.access.result.json"
				}
				if fault == "enrollment" {
					name = "controller-enrollment.result.json"
				}
				if err := root.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			providerFault := fault
			if fault == "none" || local || fault == "receipt-after-read" || fault == "failed-after-read" {
				providerFault = ""
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := proof.Configuration()
			_, _, metadata, api, calls := automationLockContentForTargetFixture(t, providerFault, cancel, r.request.Lock, c.Control, c.Resources)
			if fault == "receipt-after-read" || fault == "failed-after-read" {
				transport := api.Transport
				changed := false
				api.Transport = escrowTransport(func(req *http.Request) (*http.Response, error) {
					response, err := transport.RoundTrip(req)
					if !changed {
						changed = true
						if fault == "receipt-after-read" {
							if writeErr := root.WriteFile("host.access.result.json", []byte(`{}`), 0600); writeErr != nil {
								t.Fatal(writeErr)
							}
						} else if writeErr := writeEnrollmentFile(root, "host.access.failed.json", []byte(`{}`)); writeErr != nil {
							t.Fatal(writeErr)
						}
					}
					return response, err
				})
			}
			observed, err := observeEnrolledApplicationRotation(ctx, root, r, proof.SessionKeySHA256(), metadata, api)
			if fault == "none" {
				if err != nil || !observed.fresh(c.Control, time.Now().UTC()) || observed.validUntil.After(r.request.ValidUntil) {
					t.Fatal("valid original lock rejected", err)
				}
			} else if err != ErrApplicationRotationRequest || observed.generation != "" {
				t.Fatal("unsafe read accepted", fault, err)
			}
			if local && *calls != 0 {
				t.Fatal("local rejection reached provider")
			}
		})
	}
}

func TestApplicationRotationReviewBeforeOwnership(t *testing.T) {
	_, _, _, _, v := rotationReviewFixture(t)
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "unknown", "duplicate", "trailing", "oversize", "account", "account-control", "account-unicode-space", "account-long", "environment", "future", "expired", "long", "zero-now", "local-now", "observation-expired", "both-active", "duplicate-profile", "same-slot", "zero-protection", "secret-scope"} {
		t.Run(fault, func(t *testing.T) {
			var review ApplicationRotationReview
			if json.Unmarshal(raw, &review) != nil {
				t.Fatal("fixture")
			}
			now := v.CreatedAt
			switch fault {
			case "account":
				review.Account = "owner"
			case "account-control":
				review.Account = "owner\x00@example.invalid"
			case "account-unicode-space":
				review.Account = "owner\u2003@example.invalid"
			case "account-long":
				review.Account = strings.Repeat("a", 255) + "@example.invalid"
			case "environment":
				review.Environment = "foreign/path"
			case "future":
				now = v.CreatedAt.Add(-time.Nanosecond)
			case "expired":
				now = v.ValidUntil
			case "long":
				review.ValidUntil = v.CreatedAt.Add(30*time.Minute + time.Nanosecond)
			case "zero-now":
				now = time.Time{}
			case "local-now":
				now = v.CreatedAt.In(time.FixedZone("other", 3600))
			case "observation-expired":
				review.Observation.ValidUntil = v.CreatedAt
			case "both-active":
				review.Observation.Pairs[0].B.State = "active"
			case "duplicate-profile":
				review.Observation.Pairs = append(review.Observation.Pairs, review.Observation.Pairs[0])
			case "same-slot":
				review.StandbyUser = review.ActiveUser
			case "zero-protection":
				review.ProtectionSHA256 = strings.Repeat("0", 64)
			case "secret-scope":
				review.Secret += "-foreign"
			}
			candidate, err := json.Marshal(review)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "unknown":
				candidate = append([]byte(`{"unknown":true,`), candidate[1:]...)
			case "duplicate":
				candidate = append([]byte(`{"schema":"ApplicationRotationReviewV1",`), candidate[1:]...)
			case "trailing":
				candidate = append(candidate, '\n')
			case "oversize":
				candidate = bytes.Repeat([]byte("x"), MaxApplicationRotationRequestBytes+1)
			}
			got, err := ParseApplicationRotationReview(candidate, now)
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
				encoded, err := json.Marshal(got)
				if err != nil || !bytes.Equal(encoded, raw) {
					t.Fatal("review changed")
				}
				candidate[0] = '!'
				review.Observation.Pairs[0].Profile = "changed"
				if got.Observation.Pairs[0].Profile != v.Profile {
					t.Fatal("review aliases caller")
				}
			} else if err != ErrApplicationRotationRequest || got.Schema != "" {
				t.Fatal("invalid review accepted", fault, err)
			}
		})
	}
	// A review remains usable after the observation expires: admission must
	// independently refresh it. Its own authorization lifetime remains bounded.
	if _, err := ParseApplicationRotationReview(raw, v.ValidUntil.Add(-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationRotationRequestBindsLifecyclePolicyToOwnership(t *testing.T) {
	_, proof, records, history, review := rotationReviewFixture(t)
	review.Schema = "ApplicationRotationReviewV2"
	review.ValidUntil = review.CreatedAt.Add(2 * time.Hour)
	review.Lifecycle = &ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 1800, RetirementMode: "after-grace", GraceHours: 24, HealthTimeoutSeconds: 300, HealthChecks: []ApplicationRotationHealthCheck{{Name: "application", URL: "https://app.example.invalid/health", Expect: 200}}}
	request := rotationRequestFixture(t, review)
	raw := rotationRequestBytes(t, request)
	parsed, err := ParseApplicationRotationRequest(raw, review.CreatedAt)
	if err != nil || !parsed.matchesHistory(proof, records, history) {
		t.Fatal("full review lost original binding", err)
	}
	request.Review.Lifecycle.AllowIdle = true
	request.Review.Lifecycle.HealthChecks[0].URL = "https://changed.example.invalid/health"
	if _, err := ParseApplicationRotationRequest(rotationRequestBytes(t, request), review.CreatedAt); err == nil {
		t.Fatal("changed policy reused original ownership")
	}
	if parsed.request.Review.Lifecycle.AllowIdle || parsed.request.Review.Lifecycle.HealthChecks[0].URL != "https://app.example.invalid/health" {
		t.Fatal("caller policy mutated parsed authority")
	}
	// Replacing the full review with preparation-only consent also changes the
	// acquired plan digest, even with the same actor, operation and resources.
	request.Review.Schema = "ApplicationRotationReviewV1"
	request.Review.Lifecycle = nil
	request.Review.ValidUntil = request.Review.CreatedAt.Add(20 * time.Minute)
	if _, err := ParseApplicationRotationRequest(rotationRequestBytes(t, request), review.CreatedAt); err == nil {
		t.Fatal("changed consent scope reused lifecycle ownership")
	}
}
