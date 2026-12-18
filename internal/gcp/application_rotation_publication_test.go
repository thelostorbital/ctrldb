// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func rotationPublicationHostReport(t *testing.T, h *ApplicationHistory, request hostoperation.ApplicationRotationRequest, requestSHA string) hostoperation.ApplicationRotationPublicationObservation {
	t.Helper()
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		t.Fatal(err)
	}
	users := rotationHostUserReport(h.grant, desired, h.receipt)
	users.Pairs[0].B.State = "active"
	if request.ValidUntil.Before(users.ValidUntil) {
		users.ValidUntil = request.ValidUntil
	}
	previous := h.receipt.Profiles[0].Secret
	published := previous
	published.Version = "projects/" + users.Resources.ProjectNumber + "/secrets/" + strings.Split(request.Review.Secret, "/")[3] + "/versions/2"
	published.AddedAt = users.ObservedAt
	published.SHA256 = strings.Repeat("e", 64)
	return hostoperation.ApplicationRotationPublicationObservation{Schema: "HostApplicationRotationPublicationObservationV1", RequestSHA256: requestSHA, PublicationSHA256: strings.Repeat("a", 64), PreviousVersion: previous, PublishedVersion: published, Users: users}
}

func TestOriginalApplicationRotationPublicationChecksHistoryBeforeCallback(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	dir, op, _, key := applicationHistoryFixture(t)
	h, err := ReadApplicationHistory(dir, op, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "schema", "request", "journal", "previous", "foreign-version", "version-alias", "future-version", "changed-active", "changed-standby", "standby-locked", "missing-pair", "expired", "too-long", "unknown-field", "duplicate-field", "expires-in-callback"} {
		t.Run(fault, func(t *testing.T) {
			signed := signedApplicationRotationHostFixture(t, h, key, rotationLifecycleReviewFixture)
			conn, access, peer := rotationHostSSHFixture(t, h.grant, key, "", func(command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest) []byte {
				report := rotationPublicationHostReport(t, h, request, command.RequestSHA256)
				switch fault {
				case "schema":
					report.Schema = "future"
				case "request":
					report.RequestSHA256 = strings.Repeat("f", 64)
				case "journal":
					report.PublicationSHA256 = strings.Repeat("0", 64)
				case "previous":
					report.PreviousVersion.Version += "0"
				case "foreign-version":
					report.PublishedVersion.Version = strings.Replace(report.PublishedVersion.Version, "/secrets/", "/secrets/foreign-", 1)
				case "version-alias":
					report.PublishedVersion.Version = strings.TrimSuffix(report.PublishedVersion.Version, "2") + "latest"
				case "future-version":
					report.PublishedVersion.AddedAt = report.Users.ObservedAt.Add(time.Second)
				case "changed-active":
					report.Users.Pairs[0].A.DocumentSHA256 = strings.Repeat("f", 64)
				case "changed-standby":
					report.Users.Pairs[0].B.UserID = strings.Repeat("f", 32)
				case "standby-locked":
					report.Users.Pairs[0].B.State = "authorizationLocked"
				case "missing-pair":
					report.Users.Pairs = nil
				case "expired":
					report.Users.ValidUntil = report.Users.ObservedAt
				case "too-long":
					report.Users.ValidUntil = request.ValidUntil.Add(time.Second)
				}
				raw, err := json.Marshal(report)
				if err != nil {
					panic(err)
				}
				if fault == "unknown-field" {
					raw = append([]byte(`{"unknown":true,`), raw[1:]...)
				}
				if fault == "duplicate-field" {
					raw = append([]byte(`{"schema":"HostApplicationRotationPublicationObservationV1",`), raw[1:]...)
				}
				return raw
			})
			reads := growthGuestReads{
				identity: func(context.Context) (string, error) { return h.source.number, nil },
				profile: func(context.Context) (OSLoginIdentity, error) {
					return OSLoginIdentity{account: h.source.inputs.Account, project: h.source.inputs.Project, username: access.User, digest: backupHash([]byte("profile")), observedAt: time.Now().UTC(), validUntil: access.ExpiresAt}, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					return BootstrapHostKeyObservation{target: target, public: access.HostKey.Marshal(), observedAt: time.Now().UTC(), validUntil: access.ExpiresAt}, nil
				},
				connect: func(context.Context) (net.Conn, error) { return conn, nil },
			}
			session, err := openOriginalApplicationRotation(context.Background(), h, access, key.Public().(ed25519.PublicKey), signed, func() time.Time { return time.Now().UTC() }, reads)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			var envelope hostoperation.ApplicationRotationEnvelope
			var request hostoperation.ApplicationRotationRequest
			if !canonicalGrowthRecord(signed, &envelope) || !canonicalGrowthRecord(envelope.Request, &request) {
				t.Fatal("request")
			}
			begin, err := session.DraftCommand("begin", nil, request.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := session.Exchange(context.Background(), signRotationHostCommand(t, key, begin), validateRotationHostFixture); err != nil {
				t.Fatal(err)
			}
			command, err := session.DraftCommand("publication", nil, request.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			callbacks := 0
			result, err := session.Exchange(context.Background(), signRotationHostCommand(t, key, command), func(_ context.Context, result hostoperation.ApplicationRotationCommandResult) error {
				callbacks++
				if fault == "expires-in-callback" {
					session.state.clock = func() time.Time { return request.ValidUntil.Add(-time.Nanosecond) }
				}
				clear(result.Receipt)
				return nil
			})
			if fault == "none" {
				var report hostoperation.ApplicationRotationPublicationObservation
				if err != nil || callbacks != 1 || !canonicalGrowthRecord(result.Receipt, &report) || report.Schema == "" {
					t.Fatal("valid publication inspection refused or callback corrupted receipt", err)
				}
				published, err := session.PublishedSecret()
				if err != nil {
					t.Fatal("accepted publication identity unavailable", err)
				}
				checkPublishedSecretClaim(t, h, published)
				finish, err := session.DraftCommand("finish", nil, request.ValidUntil)
				if err != nil {
					t.Fatal(err)
				}
				if session.Finish(context.Background(), signRotationHostCommand(t, key, finish)) != nil {
					t.Fatal("finish")
				}
				if _, err := session.PublishedSecret(); err == nil || session.state.published != nil {
					t.Fatal("closed exchange retained publication capability")
				}
				if _, err := published.secretRequest(h, request.ValidUntil.Add(time.Hour)); err != nil {
					t.Fatal("historical identities incorrectly require a live session", err)
				}
				checkPublishedSecretProviderBoundary(t, h, published)
			} else {
				wantCallbacks := 0
				if fault == "expires-in-callback" {
					wantCallbacks = 1
				}
				if err == nil || callbacks != wantCallbacks || !session.state.closed || session.state.published != nil || peer.calls.Load() != 2 {
					t.Fatal("invalid publication reached caller or retried", err)
				}
			}
		})
	}
}
