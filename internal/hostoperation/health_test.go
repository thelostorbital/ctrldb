// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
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
