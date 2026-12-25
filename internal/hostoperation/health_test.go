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

func TestDatabaseHealthRequiresStableEnrolledStorage(t *testing.T) {
	input, _, _, _ := protectionInputFixture(t)
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "first read error", "last read error", "wrong desired", "wrong manifest", "changed document", "changed epoch", "changed config ID", "missing epoch", "empty ID", "old read", "future read", "agent error", "slow final read", "cancel first", "cancel last"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			id := hostmongo.Identity{ReplicaSet: "example", MemberDNS: "db.example.internal"}
			var sequence []string
			calls := 0
			result, err := readConfiguredDatabaseHealth(ctx, id, nil, host.Secret{}, desired,
				func(context.Context, hostmongo.Identity, []byte, host.Secret) (hostmongo.PrimarySnapshot, error) {
					sequence = append(sequence, "primary")
					return hostmongo.PrimarySnapshot{ReplicaSet: id.ReplicaSet, Node: id.MemberDNS + ":27017", ObservedAt: time.Now().UTC()}, nil
				},
				func(context.Context, hostmongo.Identity, []byte, host.Secret) (hostmongo.Snapshot, error) {
					sequence = append(sequence, "agent")
					if fault == "agent error" {
						return hostmongo.Snapshot{}, errors.New("private provider detail")
					}
					return hostmongo.Snapshot{ReplicaSet: id.ReplicaSet, Node: id.MemberDNS + ":27017", ObservedAt: time.Now().UTC(), StorageHealthy: true}, nil
				},
				func(_ context.Context, gotID hostmongo.Identity, _ []byte, _ host.Secret, got host.PBMStorageConfiguration) (hostmongo.PBMStorageSnapshot, error) {
					calls++
					sequence = append(sequence, "storage")
					if gotID != id || got.SHA256() != desired.SHA256() {
						t.Fatal("unbound read")
					}
					now := time.Now().UTC()
					value := hostmongo.PBMStorageSnapshot{ConfigID: "0123456789abcdef01234567", DocumentSHA256: strings.Repeat("a", 64), ConfigurationSHA256: desired.SHA256(), ManifestSHA256: desired.ManifestRevision(), Epoch: hostmongo.Timestamp{Seconds: 1, Increment: 2}, ObservedAt: now}
					if calls == 1 {
						switch fault {
						case "first read error":
							return hostmongo.PBMStorageSnapshot{}, errors.New("private provider detail")
						case "old read":
							value.ObservedAt = now.Add(-time.Minute)
						case "future read":
							value.ObservedAt = now.Add(time.Minute)
						case "cancel first":
							cancel()
						}
					}
					if calls == 2 {
						switch fault {
						case "last read error":
							return hostmongo.PBMStorageSnapshot{}, errors.New("private provider detail")
						case "wrong desired":
							value.ConfigurationSHA256 = strings.Repeat("b", 64)
						case "wrong manifest":
							value.ManifestSHA256 = strings.Repeat("b", 64)
						case "changed document":
							value.DocumentSHA256 = strings.Repeat("b", 64)
						case "changed epoch":
							value.Epoch.Increment++
						case "changed config ID":
							value.ConfigID = "1123456789abcdef01234567"
						case "cancel last":
							cancel()
						}
					}
					switch fault {
					case "missing epoch":
						value.Epoch = hostmongo.Timestamp{}
					case "empty ID":
						value.ConfigID = "000000000000000000000000"
					}
					return value, nil
				}, func() time.Time {
					now := time.Now().UTC()
					if fault == "slow final read" {
						now = now.Add(31 * time.Second)
					}
					return now
				})
			if fault == "cancel first" || fault == "cancel last" {
				expected := "storage"
				if fault == "cancel last" {
					expected = "storage,primary,agent,storage"
				}
				if err == nil || result != (DatabaseHealthObservation{}) || strings.Join(sequence, ",") != expected {
					t.Fatal("canceled reads continued or reported health")
				}
				return
			}
			if err != nil || strings.Join(sequence, ",") != "storage,primary,agent,storage" || result.PrimaryAvailable != (fault != "slow final read") || result.PBMAgentAvailable != (fault != "agent error" && fault != "slow final read") || result.PBMStorageReachable != (fault != "agent error" && fault != "slow final read") || result.PBMStorageConfigured != (fault == "none" || fault == "agent error") {
				t.Fatal("misconfiguration hidden or independent health lost", result, err)
			}
		})
	}
}

func TestDatabaseHealthDerivesOnlyEnrolledDesiredStorage(t *testing.T) {
	_, supported, _, _ := protectionInputFixture(t)
	root, pin, at, _ := enrolledBootFixture(t, func(input *RunnerInput) {
		input.Manifest = supported.Manifest
		input.Request.ManifestSHA256 = supported.Request.ManifestSHA256
	})
	// Initial admission has expired: only desired configuration may escape.
	proof, records, err := loadEnrolledBoot(root, pin, at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	desired, err := enrolledHealthStorage(proof, records)
	if err != nil || desired.ManifestRevision() != proof.Configuration().ManifestSHA256 || len(desired.JSON()) == 0 {
		t.Fatal("enrolled desired storage unavailable", err)
	}
	other := *proof
	other.grant.Configuration.ManifestSHA256 = strings.Repeat("f", 64)
	if _, err := enrolledHealthStorage(&other, records); err == nil {
		t.Fatal("foreign manifest admitted")
	}
	if _, err := enrolledHealthStorage(nil, records); err == nil {
		t.Fatal("missing enrollment admitted")
	}
	if _, err := enrolledHealthStorage(proof, nil); err == nil {
		t.Fatal("missing input admitted")
	}
}

func TestDatabaseHealthRefusesUnsupportedEnrolledStorage(t *testing.T) {
	// The general boot fixture permits parallelCollections=4; this pinned
	// single-node PBM storage implementation supports only 1. Never normalize it.
	root, pin, at, _ := enrolledBootFixture(t)
	proof, records, err := loadEnrolledBoot(root, pin, at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enrolledHealthStorage(proof, records); err == nil {
		t.Fatal("unsupported enrolled settings silently changed")
	}
}
