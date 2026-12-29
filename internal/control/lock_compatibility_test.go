// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/json"
	"testing"
)

// Use the legacy wire type, rather than changing a V2 schema string and
// leaving its checksum invalid. A valid old released record is not migration
// authority, and an old held record cannot be treated as an absent lock.
func TestDeploymentAcquisitionPreservesLegacyLocksWithoutWrites(t *testing.T) {
	for _, state := range []string{LockStateHeld, LockStateReleased} {
		t.Run(state, func(t *testing.T) {
			o, probe, clock := deploymentOptions(t)
			legacy := LockRecordV1{Schema: LockRecordSchemaV1, Environment: o.Record.Environment, State: state, Readers: []string{}, CLIVersion: "v0.0.0-test"}
			if state == LockStateHeld {
				legacy.WorkflowID, legacy.OperationID, legacy.PlanID = o.Record.WorkflowID, o.Record.OperationID, o.Record.PlanID
				legacy.Holder = &LockHolder{Account: o.Record.Holder.Account, Hostname: o.Record.Holder.Hostname, PID: o.Record.Holder.PID}
				legacy.AcquiredAt, legacy.HeartbeatAt, legacy.LeaseUntil = o.Record.AcquiredAt, o.Record.HeartbeatAt, o.Record.LeaseUntil
				legacy.ExcludesHostAutomations = true
			}
			raw, err := json.Marshal(legacy)
			if err != nil {
				t.Fatal(err)
			}
			memory := NewMemoryControlStoreWithClock(clock.Now)
			name, err := LockObjectName(legacy.Environment)
			if err != nil {
				t.Fatal(err)
			}
			original, err := memory.Create(o.Context, name, raw)
			if err != nil {
				t.Fatal(err)
			}
			probe.EnvironmentLockStore, err = NewEnvironmentLockStore(memory, legacy.Environment)
			if err != nil {
				t.Fatal(err)
			}
			if handle, err := probe.ReadExact(o.Context); err == nil || len(handle.Bytes) != 0 {
				t.Fatal("legacy record admitted by V2 reader")
			}
			manager, err := acquireDeploymentOwnership(o)
			if manager != nil {
				stopDeploymentManager(t, manager)
			}
			if err == nil || manager != nil || probe.creates != 0 || probe.swaps != 0 {
				t.Fatal("legacy record triggered ownership or a migration write", err)
			}
			after, err := memory.Read(o.Context, name)
			if err != nil || after.Descriptor != original || !bytes.Equal(after.Content, raw) {
				t.Fatal("legacy evidence changed", err)
			}
		})
	}
}
