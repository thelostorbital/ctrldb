// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"strings"
	"testing"
	"time"
)

func TestDatabaseHealthKeepsPrimaryAndAgentFailuresIndependent(t *testing.T) {
	for _, fault := range []string{"none", "primary error", "agent error", "storage unreachable", "old primary", "future agent", "wrong replica", "wrong node", "cancel before", "cancel during"} {
		t.Run(fault, func(t *testing.T) {
			id := hostmongo.Identity{ReplicaSet: "example", MemberDNS: "db.example.internal"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			calls := 0
			result, err := readDatabaseHealth(ctx, id, nil, host.Secret{}, func(context.Context, hostmongo.Identity, []byte, host.Secret) (hostmongo.PrimarySnapshot, error) {
				calls++
				now := time.Now().UTC()
				replica := id.ReplicaSet
				if fault == "primary error" {
					return hostmongo.PrimarySnapshot{}, errors.New("private error")
				}
				if fault == "old primary" {
					now = now.Add(-time.Minute)
				}
				if fault == "wrong replica" {
					replica = "other"
				}
				if fault == "cancel during" {
					cancel()
				}
				return hostmongo.PrimarySnapshot{ReplicaSet: replica, Node: id.MemberDNS + ":27017", ObservedAt: now}, nil
			}, func(context.Context, hostmongo.Identity, []byte, host.Secret) (hostmongo.Snapshot, error) {
				calls++
				now := time.Now().UTC()
				node := id.MemberDNS + ":27017"
				if fault == "agent error" {
					return hostmongo.Snapshot{}, errors.New("private error")
				}
				if fault == "future agent" {
					now = now.Add(time.Minute)
				}
				if fault == "wrong node" {
					node = "other.example.internal:27017"
				}
				return hostmongo.Snapshot{ReplicaSet: id.ReplicaSet, Node: node, ObservedAt: now, StorageHealthy: fault != "storage unreachable"}, nil
			})
			if fault == "cancel before" || fault == "cancel during" {
				want := 0
				if fault == "cancel during" {
					want = 1
				}
				if err == nil || result != (DatabaseHealthObservation{}) || calls != want {
					t.Fatal("cancellation produced report or further read")
				}
				return
			}
			primaryOK := fault != "primary error" && fault != "old primary" && fault != "wrong replica"
			agentOK := fault != "agent error" && fault != "future agent" && fault != "wrong node"
			if err != nil || calls != 2 || result.PrimaryAvailable != primaryOK || result.PBMAgentAvailable != agentOK || result.PBMStorageReachable != (agentOK && fault != "storage unreachable") || result.AuthorizationSHA256 != "" {
				t.Fatal("failed probe masked or independent state lost", result, err)
			}
		})
	}
}
func TestDatabaseHealthPublicEntryRefusesMissingCustody(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		result, err := InspectEnrolledDatabaseHealth(ctx, nil, nil, "", "")
		if !errors.Is(err, errDatabaseHealth) || result != (DatabaseHealthObservation{}) {
			t.Fatal("missing installed custody accepted")
		}
	}
}

func TestDatabaseHealthBindsVerifiedTLSDeadline(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Second)
	for _, fault := range []string{"none", "changed authorization", "changed certificate", "changed expiry", "expired", "unknown expiry", "future probe", "old probe", "stale prerequisites", "already bound"} {
		t.Run(fault, func(t *testing.T) {
			before := BootHostObservation{Schema: "HostBootPrerequisitesV1", AuthorizationSHA256: strings.Repeat("a", 64), CertificateSHA256: strings.Repeat("b", 64), EffectiveTLSExpiresAt: at.Add(14 * 24 * time.Hour), ObservedAt: at, ValidUntil: at.Add(time.Minute)}
			after := before
			after.ObservedAt = at.Add(2 * time.Second)
			health := DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", PrimaryAvailable: true, PBMAgentAvailable: true, PBMStorageReachable: true, ObservedAt: at.Add(time.Second)}
			now := at.Add(3 * time.Second)
			switch fault {
			case "changed authorization":
				after.AuthorizationSHA256 = strings.Repeat("c", 64)
			case "changed certificate":
				after.CertificateSHA256 = strings.Repeat("c", 64)
			case "changed expiry":
				after.EffectiveTLSExpiresAt = after.EffectiveTLSExpiresAt.Add(time.Hour)
			case "expired":
				before.EffectiveTLSExpiresAt = now
				after.EffectiveTLSExpiresAt = now
			case "unknown expiry":
				before.EffectiveTLSExpiresAt = time.Time{}
				after.EffectiveTLSExpiresAt = time.Time{}
			case "future probe":
				health.ObservedAt = now.Add(time.Second)
			case "old probe":
				health.ObservedAt = at.Add(-time.Second)
			case "stale prerequisites":
				before.ValidUntil = now
			case "already bound":
				health.AuthorizationSHA256 = before.AuthorizationSHA256
			}
			got, err := bindDatabaseHealth(before, after, health, now)
			if fault == "none" {
				if err != nil || !got.EffectiveTLSExpiresAt.Equal(before.EffectiveTLSExpiresAt) || got.AuthorizationSHA256 != before.AuthorizationSHA256 || !got.PrimaryAvailable || got.EffectiveTLSExpiresAt.Equal(before.ValidUntil) {
					t.Fatal("verified TLS expiry lost or replaced by freshness deadline")
				}
			} else if err == nil || got != (DatabaseHealthObservation{}) {
				t.Fatal("unverified TLS health report admitted", fault)
			}
		})
	}
}
