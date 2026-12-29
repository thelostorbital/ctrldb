// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostsystemd

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"
)

// VerifyAutomationHistory validates the closed successful installation sequence
// emitted by InstallAutomation: files written, enable reply, timers queued, then
// verified. These imported receipts prove no current unit state or authority.
// A startup coordinator must still inspect installed files/units, activation
// provenance, operation fences, current resources and exclusive ownership.
func (a AutomationUnits) VerifyAutomationHistory(intent AutomationReceipt, records []AutomationReceipt, notBefore, now time.Time) bool {
	return a.verifyAutomationHistory(intent, records, notBefore, now, "/etc/systemd/system")
}
func (a AutomationUnits) verifyAutomationHistory(intent AutomationReceipt, records []AutomationReceipt, notBefore, now time.Time, directory string) bool {
	if a.digest == "" || len(records) != 4 || notBefore.IsZero() || now.IsZero() || notBefore.Location() != time.UTC || now.Location() != time.UTC || now.Before(notBefore) || !uniqueName.MatchString(intent.Manager) || len(intent.Manager) > 128 {
		return false
	}
	expected := AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: a.digest, Manager: intent.Manager, Written: []string{}, Changes: []UnitFileChange{}, Started: []string{}, ObservedAt: intent.ObservedAt}
	previous := notBefore
	check := func(actual AutomationReceipt) bool {
		if actual.ObservedAt.IsZero() || actual.ObservedAt.Location() != time.UTC || actual.ObservedAt.Before(previous) || actual.ObservedAt.After(now) {
			return false
		}
		expected.ObservedAt = actual.ObservedAt
		raw, err := json.Marshal(actual)
		want, wantErr := json.Marshal(expected)
		if err != nil || wantErr != nil || !bytes.Equal(raw, want) {
			return false
		}
		previous = actual.ObservedAt
		return true
	}
	if !check(intent) {
		return false
	}
	expected.Written = a.Names()
	if !check(records[0]) {
		return false
	}
	expected.Changes = a.links(directory)
	slices.SortFunc(expected.Changes, func(x, y UnitFileChange) int {
		if x.Path < y.Path {
			return -1
		}
		if x.Path > y.Path {
			return 1
		}
		return 0
	})
	expected.ReplyAccepted = true
	if !check(records[1]) {
		return false
	}
	expected.Started = a.Timers()
	if !check(records[2]) {
		return false
	}
	expected.Verified = true
	return check(records[3])
}
