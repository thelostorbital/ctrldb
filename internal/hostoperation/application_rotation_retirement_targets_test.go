// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"strings"
	"testing"
)

func TestApplicationRotationRetirementTargetsBindOriginalPairsAndPolicy(t *testing.T) {
	for _, mode := range []string{"lock-now", "after-grace"} {
		t.Run(mode, func(t *testing.T) {
			for _, fault := range []string{"none", "idle", "schema", "policy", "hours", "unconverged", "no-second", "request", "history", "configuration", "missing-pair", "profile", "review-profile", "old-user", "new-user", "old-uuid", "new-uuid", "same-uuid", "old-owner", "new-owner", "old-locked", "new-locked", "active-name", "standby-name"} {
				t.Run(fault, func(t *testing.T) {
					_, history, request, _, start, sample := rotationHandoverFixture(t, false)
					value := request.request
					value.Review.Lifecycle.RetirementMode = mode
					if mode == "after-grace" {
						value.Review.Lifecycle.GraceHours = 24
					}
					if fault == "idle" {
						value.Review.Lifecycle.AllowIdle = true
					}
					value = rotationRequestFixture(t, value.Review)
					request, err := ParseApplicationRotationRequest(rotationRequestBytes(t, value), value.IssuedAt)
					if err != nil {
						t.Fatal(err)
					}
					second := sample(start)
					second.RequestSHA256 = request.SHA256()
					report := ApplicationRotationHandoverObservation{Converged: true, Second: &second, ObservedAt: second.Users.ObservedAt}
					switch fault {
					case "schema":
						request.request.Review.Schema = "ApplicationRotationReviewV1"
					case "policy":
						request.request.Review.Lifecycle = nil
					case "hours":
						request.request.Review.Lifecycle.GraceHours = 12
					case "unconverged":
						report.Converged = false
					case "no-second":
						report.Second = nil
					case "request":
						second.RequestSHA256 = strings.Repeat("f", 64)
					case "history":
						history.digest = strings.Repeat("f", 64)
					case "configuration":
						request.request.Review.Observation.ConfigurationSHA256 = strings.Repeat("f", 64)
					case "missing-pair":
						second.Users.Pairs = nil
					case "profile":
						second.Users.Pairs[0].Profile = "foreign"
					case "review-profile":
						request.request.Review.Profile = "foreign"
					case "old-user":
						second.Users.Pairs[0].A.User = "foreign-a"
					case "new-user":
						second.Users.Pairs[0].B.User = "foreign-b"
					case "old-uuid":
						second.Users.Pairs[0].A.UserID = strings.Repeat("f", 32)
					case "new-uuid":
						second.Users.Pairs[0].B.UserID = strings.Repeat("f", 32)
					case "same-uuid":
						second.Users.Pairs[0].B.UserID = second.Users.Pairs[0].A.UserID
					case "old-owner":
						second.Users.Pairs[0].A.OperationID = "op-ffffffffffffffff"
					case "new-owner":
						second.Users.Pairs[0].B.OperationID = "op-ffffffffffffffff"
					case "old-locked":
						second.Users.Pairs[0].A.State = "authorizationLocked"
					case "new-locked":
						second.Users.Pairs[0].B.State = "authorizationLocked"
					case "active-name":
						request.request.Review.ActiveUser = "foreign-a"
					case "standby-name":
						request.request.Review.StandbyUser = "foreign-b"
					}
					desired, err := rotationRetirementTargets(history, request, report)
					success := fault == "none" || fault == "idle"
					if (err == nil) != success {
						t.Fatal("retirement target binding", fault, err)
					}
					if !success {
						if desired.OperationID != "" || len(desired.Users) != 0 {
							t.Fatal("partial targets escaped")
						}
						return
					}
					if desired.Mode != mode || desired.GraceHours != value.Review.Lifecycle.GraceHours || desired.AllowIdle != (fault == "idle") || desired.Old.Name != value.Review.ActiveUser || desired.New.Name != value.Review.StandbyUser || desired.OldBefore != second.Users.Pairs[0].A || desired.NewBefore != second.Users.Pairs[0].B || len(desired.Users) != 2*len(history.receipt.Profiles) {
						t.Fatal("wrong targets or policy")
					}
					desired.Old.Databases[0] = "caller-change"
					again, err := rotationRetirementTargets(history, request, report)
					if err != nil || again.Old.Databases[0] == "caller-change" {
						t.Fatal("target databases alias original configuration")
					}
				})
			}
		})
	}
}

func TestApplicationRotationRetirementNativeReadRequiresCustody(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		desired, err := readRotationRetirement(ctx, nil, applicationAccessHistory{}, ParsedApplicationRotationRequest{}, nil)
		if err == nil || desired.OperationID != "" || len(desired.Users) != 0 {
			t.Fatal("missing native custody accepted")
		}
	}
}
