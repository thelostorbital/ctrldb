// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package retention

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

func fixture() (Policy, Snapshot) {
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	p := Policy{DailyDays: 2, WeeklyWeeks: 2, MonthlyMonths: 2, VerificationMaxAgeDays: 7, Holds: []Hold{}}
	s := Snapshot{Prefix: "staging", ObservedAt: now, Backups: []Backup{}, Chunks: []Chunk{}}
	for _, day := range []int{0, 1, 2, 3, 4, 7, 8, 14, 40, 41, 80} {
		name := now.AddDate(0, 0, -day).Format("2006-01-02")
		at := now.AddDate(0, 0, -day).Add(-time.Hour)
		s.Backups = append(s.Backups, Backup{Name: name, MetadataObject: "staging/" + name + ".pbm.json", MetadataGeneration: "123", CompletedAt: at.Add(time.Minute), RestoreTime: at, Bytes: 100})
	}
	return p, s
}
func decision(t *testing.T, p Preview, name string) BackupDecision {
	t.Helper()
	for _, b := range p.Backups {
		if b.Name == name {
			return b
		}
	}
	t.Fatal("missing backup", name)
	return BackupDecision{}
}
func TestPreviewTierSelectionAndPITRCutoff(t *testing.T) {
	p, s := fixture()
	out, err := Build(p, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"2026-10-14", "2026-10-13", "2026-10-12", "2026-10-11", "2026-09-30"} {
		if decision(t, out, name).State != "retained" {
			t.Fatal("lost tier or PITR base", name)
		}
	}
	for _, name := range []string{"2026-10-10", "2026-10-07", "2026-10-06", "2026-09-04", "2026-09-03", "2026-07-26"} {
		if decision(t, out, name).State != "overdue" {
			t.Fatal("wrong overdue classification", name)
		}
	}
	if out.OverdueBackups != 6 || out.OverdueBackupBytes != 600 || out.DeletionAuthorized || out.PITRKeepFrom == nil || !out.PITRKeepFrom.Equal(s.Backups[2].RestoreTime) {
		t.Fatal(out)
	}
	reversed := s
	slices.Reverse(reversed.Backups)
	again, err := Build(p, reversed)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := json.Marshal(out)
	second, _ := json.Marshal(again)
	if string(first) != string(second) {
		t.Fatal("input order changed preview")
	}
}
func TestPreviewHoldsPreserveRangeBaseAndObjects(t *testing.T) {
	p, s := fixture()
	now := s.ObservedAt
	p.Holds = []Hold{
		{Name: "named", Reason: "incident", Owner: "operator", Expiry: "never", Scope: HoldScope{Backups: []string{"2026-10-10"}}},
		{Name: "range", Reason: "incident", Owner: "operator", Expiry: now.Add(time.Hour).Format(time.RFC3339), Scope: HoldScope{Ranges: []TimeRange{{Start: now.AddDate(0, 0, -39), End: now.AddDate(0, 0, -30)}}}},
		{Name: "expired", Reason: "incident", Owner: "operator", Expiry: now.Format(time.RFC3339), Scope: HoldScope{Backups: []string{"2026-07-26"}}},
	}
	s.Backups[9].ProviderHold = true
	s.Chunks = []Chunk{{Name: "staging/pbmPitr/old", Start: now.AddDate(0, 0, -81), End: now.AddDate(0, 0, -80), Bytes: 5}, {Name: "staging/pbmPitr/held", Start: now.AddDate(0, 0, -82), End: now.AddDate(0, 0, -81), Bytes: 7, ProviderHold: true}, {Name: "staging/pbmPitr/current", Start: s.Backups[8].RestoreTime, End: now, Bytes: 11}}
	out, err := Build(p, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"2026-10-10", "2026-09-04", "2026-09-03"} {
		if decision(t, out, name).State != "retained" {
			t.Fatal(name)
		}
	}
	if out.Holds[2].Active || out.Holds[0].MatchedBackups != 1 || out.OverdueChunkBytes != 5 || !out.PITRKeepFrom.Equal(s.Backups[8].RestoreTime) {
		t.Fatal(out)
	}
	if out.Chunks[0].State != "retained" || out.Chunks[1].State != "overdue" || out.Chunks[2].State != "retained" {
		t.Fatal(out.Chunks)
	}
}
func TestPreviewCalendarBoundariesAndMissingBase(t *testing.T) {
	p, s := fixture()
	s.ObservedAt = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	s.Backups = nil
	out, err := Build(p, s)
	if err != nil || out.PITRKeepFrom != nil || out.DeletionAuthorized || len(out.Gaps) < 3 {
		t.Fatal(out, err)
	}
	if weekStart(s.ObservedAt).Format("2006-01-02") != "2026-12-28" || monthStart(s.ObservedAt).Format("2006-01-02") != "2027-01-01" {
		t.Fatal("calendar boundary")
	}
}
func TestPreviewRejectsAmbiguousEvidence(t *testing.T) {
	for _, fault := range []string{"policy", "generation", "duplicate", "future", "foreign", "negative", "overflow", "hold-scope", "hold-expiry", "chunk-range", "control"} {
		t.Run(fault, func(t *testing.T) {
			p, s := fixture()
			switch fault {
			case "policy":
				p.DailyDays = math.MaxInt
			case "generation":
				s.Backups[0].MetadataGeneration = "01"
			case "duplicate":
				s.Backups = append(s.Backups, s.Backups[0])
			case "future":
				s.Backups[0].CompletedAt = s.ObservedAt.Add(time.Second)
			case "foreign":
				s.Backups[0].MetadataObject = "other/backup.pbm.json"
			case "negative":
				s.Backups[0].Bytes = -1
			case "overflow":
				s.Backups[0].Bytes = math.MaxInt64
			case "hold-scope":
				p.Holds = []Hold{{Name: "x", Owner: "operator", Reason: "reason", Expiry: "never", Scope: HoldScope{Prefix: "staging", Backups: []string{"x"}}}}
			case "hold-expiry":
				p.Holds = []Hold{{Name: "x", Owner: "operator", Reason: "reason", Expiry: "bad", Scope: HoldScope{Prefix: "staging"}}}
			case "chunk-range":
				s.Chunks = []Chunk{{Name: "staging/chunk", Start: s.ObservedAt, End: s.ObservedAt, Bytes: 1}}
			case "control":
				s.Prefix = "staging" + string(rune(27))
			}
			if out, err := Build(p, s); err == nil || out.Schema != "" {
				t.Fatal("unusable evidence accepted")
			}
		})
	}
}
func TestPreviewPrefixHoldDoesNotMatchSibling(t *testing.T) {
	if prefixContains("staging/a", "staging/ab/file") || !prefixContains("staging/a/", "staging/a/file") {
		t.Fatal("prefix boundary")
	}
	p, s := fixture()
	p.Holds = []Hold{{Name: "all", Owner: "operator", Reason: "retain", Expiry: "never", Scope: HoldScope{Prefix: "staging"}}}
	out, err := Build(p, s)
	if err != nil || out.OverdueBackups != 0 || out.Holds[0].MatchedBackups != len(s.Backups) {
		t.Fatal(out, err)
	}
	for _, b := range out.Backups {
		if !strings.Contains(strings.Join(b.Reasons, " "), "hold all") {
			t.Fatal(b)
		}
	}
}

func TestPreviewDoesNotHideSameSecondPITRGaps(t *testing.T) {
	p, s := fixture()
	base := s.Backups[2].RestoreTime
	s.Backups[2].RestoreIncrement = 5
	s.Chunks = []Chunk{{Name: "staging/chunk", Start: base, StartIncrement: 6, End: s.ObservedAt, EndIncrement: 1, Bytes: 10}}
	out, err := Build(p, s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(out.Gaps, " "), "contain a gap") {
		t.Fatal("logical timestamp gap was hidden", out.Gaps)
	}
	s.Chunks[0].StartIncrement = 5
	out, err = Build(p, s)
	if err != nil || strings.Contains(strings.Join(out.Gaps, " "), "contain a gap") {
		t.Fatal(out.Gaps, err)
	}
}
