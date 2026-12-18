// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostsystemd

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestAutomationHistoryMatchesRealInstaller(t *testing.T) {
	running, b, units := automationFixture(t)
	at := time.Now().UTC()
	j := &automationJournal{}
	if _, err := running.InstallAutomation(context.Background(), units, j); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if len(j.intents) != 1 || !units.verifyAutomationHistory(j.intents[0], j.records, at, now, b.definitions.directory) {
		t.Fatal("real installation history refused", len(j.records))
	}
	if units.VerifyAutomationHistory(j.intents[0], j.records, at, now) {
		t.Fatal("foreign installed unit directory accepted")
	}
	for _, fault := range []string{"missing", "extra", "reordered", "premature verified", "no final verification", "foreign manager", "foreign digest", "wrong link", "missing enable", "wrong timers", "future", "before grant", "noncanonical nil"} {
		t.Run(fault, func(t *testing.T) {
			data, _ := json.Marshal(j.records)
			var records []AutomationReceipt
			_ = json.Unmarshal(data, &records)
			intent := j.intents[0]
			switch fault {
			case "missing":
				records = records[:3]
			case "extra":
				records = append(records, records[3])
			case "reordered":
				records[1], records[2] = records[2], records[1]
			case "premature verified":
				records[0].Verified = true
			case "no final verification":
				records[3].Verified = false
			case "foreign manager":
				records[2].Manager = ":1.999"
			case "foreign digest":
				records[3].UnitsSHA256 = "foreign"
			case "wrong link":
				records[1].Changes[0].Source = "/foreign/unit"
			case "missing enable":
				records[2].ReplyAccepted = false
			case "wrong timers":
				records[3].Started = []string{units.Names()[0]}
			case "future":
				records[3].ObservedAt = now.Add(time.Second)
			case "before grant":
				intent.ObservedAt = at.Add(-time.Second)
			case "noncanonical nil":
				records[0].Changes = nil
			}
			if units.verifyAutomationHistory(intent, records, at, now, b.definitions.directory) {
				t.Fatal("invalid history accepted")
			}
		})
	}
}
