// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func rotationPreviewFixture(t *testing.T) (*ApplicationHistory, OriginalApplicationRotationPreviewOptions, ssh.Signer) {
	t.Helper()
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	dir, op, _, _ := applicationHistoryFixture(t)
	h, err := ReadApplicationHistory(dir, op, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	growthRecoveryProtection(t, h.source)
	h, err = ReadApplicationHistory(dir, op, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	c := h.grant.Configuration()
	target := hosttransport.ControlReadTarget{Control: c.Control, InstanceID: c.Resources.InstanceID, Instance: c.Resources.InstanceName, Zone: c.Resources.Zone, ServiceAccount: c.Resources.ServiceAccount}
	o := OriginalApplicationRotationPreviewOptions{Directory: dir, Account: h.source.inputs.Account, Project: h.source.inputs.Project, ApplyOperationID: op, OperationID: "op-aaaaaaaaaaaaaaaa", Profile: h.receipt.Profiles[0].Profile, ReviewValidity: 2 * time.Hour,
		Lifecycle: hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 1800, RetirementMode: "after-grace", GraceHours: 24, HealthTimeoutSeconds: 300, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "application", URL: "https://app.example.invalid/health", Expect: 200}}},
		HostAccess: func(context.Context) (hosttransport.Request, error) {
			control := target
			return hosttransport.Request{User: "operator", Stack: c.StackDirectory, ReleaseSHA256: c.BundleSHA256, SessionKeySHA256: h.grant.SessionKeySHA256(), HostKey: signer.PublicKey(), Signer: signer, ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Second), ControlRead: &control}, nil
		},
	}
	return h, o, signer
}

// Provider observations are local fixtures. The user inspection crosses the
// actual pinned SSH reader; none of these tests claims live GCP acceptance.
func rotationPreviewReads(t *testing.T, h *ApplicationHistory, signer ssh.Signer, changes ...func(*hostoperation.ApplicationUsersObservation)) applicationRotationPreviewReads {
	t.Helper()
	growth, access, secretAccess := 40*time.Second, time.Minute, 30*time.Second
	pause := func(time.Duration) {}
	if liveEmulationLatencyNanos.Load() > 0 {
		// At live speed each fixture takes as long as the real reads, counted
		// from its first one. Live, 2 January 2027: protection was unfinished
		// after 60 s, 23 of them waiting for the Troubleshooter's quota. The
		// secret (two rounds of fresh policies, roles and lookups) and the host
		// reads are estimates from that run's request times.
		growth, access, secretAccess = applicationRotationReviewWindow, applicationRotationReviewWindow, applicationRotationReviewWindow
		pause = time.Sleep
	}
	return applicationRotationPreviewReads{
		protection: func(ctx context.Context, s *diskGrowthSource) (diskGrowthProtection, error) {
			return observeGrowthProtection(ctx, s, time.Now, growth, func(_ context.Context, account string, r BackupConfigurationRequest) (BackupAccessObservation, error) {
				binding, err := backupConfigurationRequestBinding(r)
				at := time.Now().UTC()
				pause(90 * time.Second)
				raw := []byte(`{"fixture":"backup-access"}`)
				return BackupAccessObservation{data: raw, hash: backupHash(raw), requestSHA256: binding, account: account, observedAt: at, validUntil: at.Add(access)}, err
			})
		},
		secret: func(_ context.Context, h *ApplicationHistory, profile string) (ApplicationSecretAccessObservation, error) {
			at := time.Now().UTC()
			pause(90 * time.Second)
			r, err := h.originalApplicationSecretRequest(profile)
			if err != nil {
				return ApplicationSecretAccessObservation{}, err
			}
			desired, err := host.RenderProvisionedAccess(h.configuration)
			if err != nil {
				return ApplicationSecretAccessObservation{}, err
			}
			claim := r.EnabledVersions[0]
			_, version, ok := escrowVersionIdentity(claim.Version, r.Original.Name, h.source.number)
			if !ok {
				t.Fatal("original version")
			}
			state := applicationSecretState{Sink: escrowSinkMetadata{Identity: r.Original}, LatestVersion: version, Enabled: []escrowVersionMetadata{{Key: claim.Key, Version: version, HostReportedSHA256: claim.HostReportedSHA256}}}
			raw := growthSourceJSON(t, map[string]any{"schema": "ApplicationSecretStateV1", "account": h.source.inputs.Account, "projectNumber": h.source.number, "configurationSHA256": desired.SHA256(), "profile": profile, "state": state})
			payload := []byte(`{"fixture":"secret-access"}`)
			return ApplicationSecretAccessObservation{data: payload, digest: backupHash(payload), observedAt: at, validUntil: at.Add(secretAccess), metadata: ApplicationSecretStateObservation{data: raw, digest: backupHash(raw), stateSHA: backupHash(growthSourceJSON(t, state)), observedAt: at, validUntil: at.Add(secretAccess)}}, nil
		},
		users: func(ctx context.Context, h *ApplicationHistory, a hosttransport.Request) (hosttransport.ApplicationUsersInspection, error) {
			return observeOriginalApplicationUsers(ctx, h, a, time.Now, growthGuestReads{
				identity: func(context.Context) (string, error) { return h.source.number, nil },
				profile: func(context.Context) (OSLoginIdentity, error) {
					at := time.Now().UTC()
					return OSLoginIdentity{account: h.source.inputs.Account, project: h.source.inputs.Project, username: a.User, digest: backupHash([]byte("profile")), observedAt: at, validUntil: a.ExpiresAt}, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					at := time.Now().UTC()
					return BootstrapHostKeyObservation{target: target, public: signer.PublicKey().Marshal(), observedAt: at, validUntil: a.ExpiresAt}, nil
				},
				connect: func(context.Context) (net.Conn, error) {
					pause(25 * time.Second)
					return applicationInspectionSSH(t, signer, h, changes...), nil
				},
			})
		},
	}
}

func TestOriginalApplicationRotationPreviewProducesExactConsent(t *testing.T) {
	h, o, signer := rotationPreviewFixture(t)
	for _, immediate := range []bool{false, true} {
		if immediate {
			o.Lifecycle.RetirementMode = "lock-now"
			o.Lifecycle.GraceHours = 0
			o.Lifecycle.AllowIdle = true
		}
		reads := rotationPreviewReads(t, h, signer)
		var protectionUntil, secretUntil time.Time
		protection, secret, users := reads.protection, reads.secret, reads.users
		reads.protection = func(ctx context.Context, source *diskGrowthSource) (diskGrowthProtection, error) {
			value, err := protection(ctx, source)
			protectionUntil = value.ValidUntil
			return value, err
		}
		reads.secret = func(ctx context.Context, history *ApplicationHistory, profile string) (ApplicationSecretAccessObservation, error) {
			if until, ok := ctx.Deadline(); !ok || until.After(protectionUntil) {
				t.Fatal("secret read outlives protection")
			}
			value, err := secret(ctx, history, profile)
			secretUntil = value.validUntil
			if value.metadata.validUntil.Before(secretUntil) {
				secretUntil = value.metadata.validUntil
			}
			return value, err
		}
		reads.users = func(ctx context.Context, history *ApplicationHistory, access hosttransport.Request) (hosttransport.ApplicationUsersInspection, error) {
			if until, ok := ctx.Deadline(); !ok || until.After(protectionUntil) || until.After(secretUntil) {
				t.Fatal("host read outlives earlier evidence")
			}
			return users(ctx, history, access)
		}
		if _, err := observeOriginalApplicationRotationPreview(context.Background(), h, o, time.Now, applicationRotationReviewWindow+time.Nanosecond, reads); err == nil || applicationRotationReviewWindow != 5*time.Minute {
			t.Fatal("a review longer than its approved window")
		}
		p, err := observeOriginalApplicationRotationPreview(context.Background(), h, o, time.Now, applicationRotationReviewWindow, reads)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		r, err := hostoperation.ParseApplicationRotationReview(p.JSON(), now)
		if err != nil {
			t.Fatal(err)
		}
		if r.Profile != o.Profile || r.ActiveUser != h.receipt.Profiles[0].Identity.User || r.StandbyUser != h.receipt.Profiles[0].Standby.User || r.Lifecycle.AllowIdle != immediate || r.ValidUntil.Sub(r.CreatedAt) != o.ReviewValidity {
			t.Fatal("scope or lifecycle lost")
		}
		var e applicationRotationPreviewEvidence
		if !canonicalGrowthRecord(p.EvidenceJSON(), &e) || e.Schema != "OriginalApplicationRotationPreviewEvidenceV1" || e.ReviewSHA256 != backupHash(p.JSON()) || e.HistorySHA256 != h.SHA256() || e.ProtectionSHA256 != r.ProtectionSHA256 || e.UserInspectionSHA256 != backupHash(e.UserInspection) || e.SecretAccessSHA256 != backupHash(e.SecretAccess) || e.ProtectionSHA256 != backupHash(e.Protection) || !e.ValidUntil.Equal(p.EvidenceValidUntil()) || !now.Before(e.ValidUntil) || e.ValidUntil.After(r.Observation.ValidUntil) || !e.ValidUntil.Before(r.ValidUntil) {
			t.Fatal("evidence binding")
		}
		a, err := control.PrepareApplicationRotationApproval(p.JSON(), r.OperationID, r.Account, backupHash(p.JSON()), r.Environment, now)
		if err != nil {
			t.Fatal(err)
		}
		approved, err := a.ReviewedApplicationRotation()
		if err != nil || approved.SecretMetadataSHA256 != r.SecretMetadataSHA256 {
			t.Fatal("approval mismatch", err)
		}
		raw, evidence := p.JSON(), p.EvidenceJSON()
		raw[0] ^= 1
		evidence[0] ^= 1
		if bytes.Equal(raw, p.JSON()) || bytes.Equal(evidence, p.EvidenceJSON()) {
			t.Fatal("returned bytes alias preview")
		}
	}
}

func TestOriginalApplicationRotationPreviewRejectsIncompleteEvidence(t *testing.T) {
	h, base, signer := rotationPreviewFixture(t)
	for _, fault := range []string{"account", "project", "operation", "profile", "policy", "duration", "access", "access-refused", "access-foreign", "access-without-target", "canceled", "protection-error", "protection-source", "protection-request", "protection-expired", "protection-future", "protection-hash", "secret-error", "secret-expired", "secret-before", "secret-digest", "secret-state-digest", "secret-version", "users-error", "clock-reversal", "expired-during", "canceled-during", "history-drift", "freeze-policy"} {
		t.Run(fault, func(t *testing.T) {
			o := base
			o.Lifecycle.HealthChecks = append([]hostoperation.ApplicationRotationHealthCheck(nil), base.Lifecycle.HealthChecks...)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads := rotationPreviewReads(t, h, signer)
			calls := 0
			shift := time.Duration(0)
			clock := func() time.Time { return time.Now().UTC().Add(shift) }
			originalProtection, originalSecret, originalUsers := reads.protection, reads.secret, reads.users
			reads.protection = func(ctx context.Context, s *diskGrowthSource) (diskGrowthProtection, error) {
				calls++
				p, err := originalProtection(ctx, s)
				switch fault {
				case "protection-error":
					return diskGrowthProtection{}, errors.New("unavailable")
				case "protection-source":
					p.SourceSHA256 = ""
				case "protection-request":
					p.RequestSHA256 = ""
				case "protection-expired":
					p.ValidUntil = time.Now().UTC().Add(-time.Second)
				case "protection-future":
					p.ObservedAt = time.Now().UTC().Add(time.Minute)
				case "protection-hash":
					p.Access.hash = ""
				case "clock-reversal":
					shift = -time.Minute
				case "expired-during":
					shift = 2 * time.Minute
				case "canceled-during":
					cancel()
				case "freeze-policy":
					o.Lifecycle.HealthChecks[0].URL = "https://changed.example.invalid/health"
				}
				return p, err
			}
			reads.secret = func(ctx context.Context, h *ApplicationHistory, profile string) (ApplicationSecretAccessObservation, error) {
				calls++
				s, err := originalSecret(ctx, h, profile)
				switch fault {
				case "secret-error":
					return ApplicationSecretAccessObservation{}, errors.New("unavailable")
				case "secret-expired":
					s.metadata.validUntil = time.Now().UTC().Add(-time.Second)
				case "secret-before":
					s.observedAt = time.Now().UTC().Add(-time.Minute)
				case "secret-digest":
					s.digest = ""
				case "secret-state-digest":
					s.metadata.digest = ""
				case "secret-version":
					var wire map[string]any
					if json.Unmarshal(s.metadata.data, &wire) != nil {
						t.Fatal("metadata")
					}
					state := wire["state"].(map[string]any)
					state["latestVersion"] = "foreign"
					s.metadata.data = growthSourceJSON(t, wire)
					s.metadata.digest = backupHash(s.metadata.data)
				}
				return s, err
			}
			name := "host-admission-" + h.source.approval.Scope().OperationID + ".protection.access.verified.json"
			original := h.source.files[name]
			reads.users = func(ctx context.Context, h *ApplicationHistory, a hosttransport.Request) (hosttransport.ApplicationUsersInspection, error) {
				calls++
				if fault == "users-error" {
					return hosttransport.ApplicationUsersInspection{}, errors.New("unavailable")
				}
				result, err := originalUsers(ctx, h, a)
				if fault == "history-drift" {
					if err := os.WriteFile(filepath.Join(h.source.directory.Path(), name), []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return result, err
			}
			defer func() {
				if fault == "history-drift" {
					if err := os.WriteFile(filepath.Join(h.source.directory.Path(), name), original, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}()
			invalid := true
			switch fault {
			case "account":
				o.Account = "foreign@example.invalid"
			case "project":
				o.Project = "foreign-project"
			case "operation":
				o.OperationID = o.ApplyOperationID
			case "profile":
				o.Profile = "unknown"
			case "policy":
				o.Lifecycle.RestartMode = "command"
			case "duration":
				o.ReviewValidity = time.Minute
			case "access":
				o.HostAccess = nil
			case "canceled":
				cancel()
			default:
				invalid = false
			}
			issue := o.HostAccess
			if strings.HasPrefix(fault, "access-") {
				o.HostAccess = func(ctx context.Context) (hosttransport.Request, error) {
					a, err := issue(ctx)
					switch fault {
					case "access-refused":
						err = errors.New("unavailable")
					case "access-foreign":
						a.SessionKeySHA256 = ""
					case "access-without-target":
						a.ControlRead = nil
					}
					return a, err
				}
			}
			p, err := observeOriginalApplicationRotationPreview(ctx, h, o, clock, time.Minute, reads)
			if fault == "freeze-policy" {
				if err != nil {
					t.Fatal(err)
				}
				r, e := hostoperation.ParseApplicationRotationReview(p.JSON(), time.Now().UTC())
				if e != nil || r.Lifecycle.HealthChecks[0].URL != base.Lifecycle.HealthChecks[0].URL {
					t.Fatal("policy alias", e)
				}
				return
			}
			if err == nil || len(p.JSON()) != 0 || len(p.EvidenceJSON()) != 0 || !p.EvidenceValidUntil().IsZero() {
				t.Fatal("unsafe review produced", fault, err)
			}
			if strings.HasPrefix(fault, "access-") && calls != 2 {
				t.Fatal("the host was read without its credential, or the credential came first", calls)
			}
			if invalid && calls != 0 {
				t.Fatal("invalid input caused I/O", calls)
			}
		})
	}
}

func TestApplicationRotationPreviewPublicEntryRefusesMissingAccess(t *testing.T) {
	c := &ReadClient{clock: time.Now, evidenceTTL: time.Minute}
	if _, err := c.ReviewOriginalApplicationRotation(context.Background(), OriginalApplicationRotationPreviewOptions{}); err == nil {
		t.Fatal("missing access admitted")
	}
}

func TestApplicationRotationLifecyclePreinspectionValidation(t *testing.T) {
	policy := hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 30, RetirementMode: "after-grace", GraceHours: 24, HealthTimeoutSeconds: 1, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "application", URL: "https://app.example.invalid/health", Expect: 200}}}
	minimum := 8*time.Minute + time.Second
	if !policy.ValidFor(minimum) || policy.ValidFor(minimum-time.Nanosecond) || !policy.ValidFor(4*time.Hour) || policy.ValidFor(4*time.Hour+time.Nanosecond) {
		t.Fatal("duration boundary")
	}
	policy.HealthChecks[0].URL = "https://app.example.invalid/health?secret=" + strings.Repeat("a", 3)
	if policy.ValidFor(time.Hour) {
		t.Fatal("unsafe health URL")
	}
}

func TestOriginalApplicationRotationPreviewRefusesOccupiedOrSwitchedStandby(t *testing.T) {
	h, o, signer := rotationPreviewFixture(t)
	for _, fault := range []string{"active-standby", "idle-standby", "switched-slots"} {
		t.Run(fault, func(t *testing.T) {
			reads := rotationPreviewReads(t, h, signer, func(report *hostoperation.ApplicationUsersObservation) {
				pair := &report.Pairs[0]
				switch fault {
				case "active-standby":
					pair.ConnectionsB.Active = 1
				case "idle-standby":
					pair.ConnectionsB.Idle = 1
				case "switched-slots":
					pair.A.State = "authorizationLocked"
					pair.B.State = "active"
				}
			})
			// These remain valid read-only inspections: the preview must separately
			// reject them as the basis for this original-creation rotation path.
			inspect := reads.users
			reads.users = func(ctx context.Context, h *ApplicationHistory, a hosttransport.Request) (hosttransport.ApplicationUsersInspection, error) {
				v, err := inspect(ctx, h, a)
				if err != nil {
					t.Fatal("inspection fixture rejected before preview", err)
				}
				return v, nil
			}
			p, err := observeOriginalApplicationRotationPreview(context.Background(), h, o, time.Now, time.Minute, reads)
			if err == nil || len(p.JSON()) != 0 {
				t.Fatal("occupied or switched standby accepted")
			}
		})
	}
}
