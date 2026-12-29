// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package retention produces informational retention decisions. It cannot
// authorize deletion, acquire ownership or invoke PBM maintenance.
package retention

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var ErrPreview = errors.New("retention preview requires complete, consistent observations and policy")

// Policy uses rolling UTC days, ISO calendar weeks and calendar months.
// Weekly/monthly tiers keep the newest completed full logical backup in each
// included period. This is CtrlDB policy, not PBM's destructive cleanup plan.
type Policy struct {
	DailyDays              int    `json:"dailyDays"`
	WeeklyWeeks            int    `json:"weeklyWeeks"`
	MonthlyMonths          int    `json:"monthlyMonths"`
	VerificationMaxAgeDays int    `json:"verificationMaxAgeDays"`
	Holds                  []Hold `json:"holds"`
}
type Hold struct {
	Name   string    `json:"name"`
	Reason string    `json:"reason"`
	Owner  string    `json:"owner"`
	Expiry string    `json:"expiry"`
	Scope  HoldScope `json:"scope"`
}
type HoldScope struct {
	Backups []string    `json:"backups,omitempty"`
	Prefix  string      `json:"prefix,omitempty"`
	Ranges  []TimeRange `json:"ranges,omitempty"`
}
type TimeRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Backup is a generation-bound projection of a supported PBM metadata object.
// It is not a verified restore or a complete database catalogue observation.
type Backup struct {
	Name               string    `json:"name"`
	MetadataObject     string    `json:"metadataObject"`
	MetadataGeneration string    `json:"metadataGeneration"`
	CompletedAt        time.Time `json:"completedAt"`
	RestoreTime        time.Time `json:"restoreTime"`
	RestoreIncrement   uint32    `json:"restoreIncrement"`
	Bytes              int64     `json:"bytes"`
	ProviderHold       bool      `json:"providerHold"`
}

// Chunk represents a live, recognized PITR object. Indexed filenames indicate
// possible dependency ranges; their existence does not prove usable contents.
type Chunk struct {
	Name           string    `json:"name"`
	Start          time.Time `json:"start"`
	StartIncrement uint32    `json:"startIncrement"`
	End            time.Time `json:"end"`
	EndIncrement   uint32    `json:"endIncrement"`
	Bytes          int64     `json:"bytes"`
	ProviderHold   bool      `json:"providerHold"`
}
type Snapshot struct {
	Prefix     string
	ObservedAt time.Time
	Backups    []Backup
	Chunks     []Chunk
}
type BackupDecision struct {
	Backup
	State   string   `json:"state"`
	Reasons []string `json:"reasons"`
}
type ChunkDecision struct {
	Chunk
	State   string   `json:"state"`
	Reasons []string `json:"reasons"`
}
type HoldStatus struct {
	Hold
	Active         bool `json:"active"`
	MatchedBackups int  `json:"matchedBackups"`
}
type Preview struct {
	Schema             string           `json:"schema"`
	Prefix             string           `json:"prefix"`
	ObservedAt         time.Time        `json:"observedAt"`
	DailyCutoff        time.Time        `json:"dailyCutoff"`
	PITRKeepFrom       *time.Time       `json:"pitrKeepFrom,omitempty"`
	PITRKeepIncrement  uint32           `json:"pitrKeepIncrement"`
	Backups            []BackupDecision `json:"backups"`
	Chunks             []ChunkDecision  `json:"chunks"`
	Holds              []HoldStatus     `json:"holds"`
	OverdueBackups     int              `json:"overdueBackups"`
	OverdueBackupBytes int64            `json:"overdueBackupBytes"`
	OverdueChunkBytes  int64            `json:"overdueChunkBytes"`
	Gaps               []string         `json:"gaps"`
	DeletionAuthorized bool             `json:"deletionAuthorized"`
}

func pointBefore(a time.Time, ai uint32, b time.Time, bi uint32) bool {
	return a.Before(b) || (a.Equal(b) && ai < bi)
}

func validTime(at time.Time) bool { _, offset := at.Zone(); return !at.IsZero() && offset == 0 }
func validPath(name string) bool {
	if name == "" || len(name) > 1024 || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return !strings.ContainsRune(name, '\\') && !strings.ContainsFunc(name, unicode.IsControl)
}
func validGeneration(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == value
}
func validPolicy(p Policy) bool {
	if p.DailyDays < 1 || p.DailyDays > 36500 || p.WeeklyWeeks < 1 || p.WeeklyWeeks > 5200 || p.MonthlyMonths < 1 || p.MonthlyMonths > 1200 || p.VerificationMaxAgeDays < 1 || p.VerificationMaxAgeDays > 36500 || len(p.Holds) > 1000 {
		return false
	}
	names := map[string]bool{}
	for _, h := range p.Holds {
		if h.Name == "" || len(h.Name) > 63 || names[h.Name] || h.Reason == "" || h.Owner == "" {
			return false
		}
		names[h.Name] = true
		if h.Expiry != "never" {
			at, err := time.Parse(time.RFC3339Nano, h.Expiry)
			if err != nil || !validTime(at) {
				return false
			}
		}
		count := 0
		if len(h.Scope.Backups) > 0 {
			count++
			seen := map[string]bool{}
			for _, b := range h.Scope.Backups {
				if !validPath(b) || strings.Contains(b, "/") || seen[b] {
					return false
				}
				seen[b] = true
			}
		}
		if h.Scope.Prefix != "" {
			count++
			if !validPath(strings.TrimSuffix(h.Scope.Prefix, "/")) {
				return false
			}
		}
		if len(h.Scope.Ranges) > 0 {
			count++
			for _, r := range h.Scope.Ranges {
				if !validTime(r.Start) || !validTime(r.End) || !r.Start.Before(r.End) {
					return false
				}
			}
		}
		if count != 1 {
			return false
		}
	}
	return true
}
func weekStart(at time.Time) time.Time {
	day := time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
	offset := (int(day.Weekday()) + 6) % 7
	return day.AddDate(0, 0, -offset)
}
func monthStart(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
}
func holdActive(h Hold, now time.Time) bool {
	if h.Expiry == "never" {
		return true
	}
	at, _ := time.Parse(time.RFC3339Nano, h.Expiry)
	return now.Before(at)
}
func prefixContains(prefix, name string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	return name == prefix || strings.HasPrefix(name, prefix+"/")
}

// Build returns a deterministic policy preview. "overdue" means outside the
// configured policy tiers and known holds, never safe or approved to delete.
// All PITR chunks at/after the oldest required base remain retained. Gaps and
// missing restore/DR/active-operation proof are explicit blockers.
func Build(p Policy, s Snapshot) (Preview, error) {
	fail := func() (Preview, error) { return Preview{}, ErrPreview }
	if !validPolicy(p) || !validPath(s.Prefix) || !validTime(s.ObservedAt) || len(s.Backups) > 1024 || len(s.Chunks) > 20000 {
		return fail()
	}
	backups := append([]Backup(nil), s.Backups...)
	sort.Slice(backups, func(i, j int) bool {
		if backups[i].RestoreTime.Equal(backups[j].RestoreTime) {
			if backups[i].RestoreIncrement != backups[j].RestoreIncrement {
				return backups[i].RestoreIncrement > backups[j].RestoreIncrement
			}
			return backups[i].Name < backups[j].Name
		}
		return backups[i].RestoreTime.After(backups[j].RestoreTime)
	})
	seen := map[string]bool{}
	var total int64
	for _, b := range backups {
		if !validPath(b.Name) || strings.Contains(b.Name, "/") || seen[b.Name] || b.MetadataObject != s.Prefix+"/"+b.Name+".pbm.json" || !validGeneration(b.MetadataGeneration) || !validTime(b.CompletedAt) || !validTime(b.RestoreTime) || b.RestoreTime.After(b.CompletedAt) || b.CompletedAt.After(s.ObservedAt) || b.Bytes <= 0 || total > math.MaxInt64-b.Bytes {
			return fail()
		}
		total += b.Bytes
		seen[b.Name] = true
	}
	chunks := append([]Chunk(nil), s.Chunks...)
	sort.Slice(chunks, func(i, j int) bool {
		if chunks[i].Start.Equal(chunks[j].Start) {
			if chunks[i].StartIncrement != chunks[j].StartIncrement {
				return chunks[i].StartIncrement < chunks[j].StartIncrement
			}
			return chunks[i].Name < chunks[j].Name
		}
		return chunks[i].Start.Before(chunks[j].Start)
	})
	seen = map[string]bool{}
	for _, c := range chunks {
		if !validPath(c.Name) || !prefixContains(s.Prefix, c.Name) || seen[c.Name] || !validTime(c.Start) || !validTime(c.End) || !pointBefore(c.Start, c.StartIncrement, c.End, c.EndIncrement) || c.End.After(s.ObservedAt) || c.Bytes <= 0 || total > math.MaxInt64-c.Bytes {
			return fail()
		}
		total += c.Bytes
		seen[c.Name] = true
	}
	out := Preview{Schema: "PBMRetentionPreviewV1", Prefix: s.Prefix, ObservedAt: s.ObservedAt, DailyCutoff: s.ObservedAt.AddDate(0, 0, -p.DailyDays), Backups: []BackupDecision{}, Chunks: []ChunkDecision{}, Holds: []HoldStatus{}, Gaps: []string{"preview does not authorize deletion; PBM maintenance is manual", "fresh restore verification, DR recovery proof and active PBM operation state must be checked before maintenance"}}
	out.Gaps = append(out.Gaps, fmt.Sprintf("restore verification within the configured maximum age of %d days is not established by this preview", p.VerificationMaxAgeDays))
	weeklyCutoff := weekStart(s.ObservedAt).AddDate(0, 0, -7*(p.WeeklyWeeks-1))
	monthlyCutoff := monthStart(s.ObservedAt).AddDate(0, -(p.MonthlyMonths - 1), 0)
	weeks, months := map[string]bool{}, map[string]bool{}
	reasons := make([][]string, len(backups))
	add := func(i int, reason string) {
		if !slices.Contains(reasons[i], reason) {
			reasons[i] = append(reasons[i], reason)
		}
	}
	for i, b := range backups {
		if i == 0 {
			add(i, "newest full logical backup")
		}
		if !b.RestoreTime.Before(out.DailyCutoff) {
			add(i, "daily tier")
		}
		year, week := b.RestoreTime.ISOWeek()
		wk := fmt.Sprintf("%04d-W%02d", year, week)
		if !b.RestoreTime.Before(weeklyCutoff) && !weeks[wk] {
			add(i, "weekly tier "+wk)
			weeks[wk] = true
		}
		mo := b.RestoreTime.Format("2006-01")
		if !b.RestoreTime.Before(monthlyCutoff) && !months[mo] {
			add(i, "monthly tier "+mo)
			months[mo] = true
		}
		if b.ProviderHold {
			add(i, "provider object hold or retention")
		}
	}
	baseAt := func(cutoff time.Time) int {
		for i, b := range backups {
			if b.RestoreTime.Before(cutoff) || (b.RestoreTime.Equal(cutoff) && b.RestoreIncrement == 0) {
				return i
			}
		}
		return -1
	}
	base := baseAt(out.DailyCutoff)
	if base < 0 {
		out.Gaps = append(out.Gaps, "no completed base exists at or before the daily cutoff")
		if len(backups) > 0 {
			base = len(backups) - 1
		}
	}
	keepBase := func(i int) {
		if i < 0 {
			return
		}
		at := backups[i].RestoreTime
		if out.PITRKeepFrom == nil || pointBefore(at, backups[i].RestoreIncrement, *out.PITRKeepFrom, out.PITRKeepIncrement) {
			out.PITRKeepFrom = &at
			out.PITRKeepIncrement = backups[i].RestoreIncrement
		}
	}
	if base >= 0 {
		add(base, "PITR base at or before daily cutoff")
		keepBase(base)
	}
	for _, h := range p.Holds {
		hs := HoldStatus{Hold: h, Active: holdActive(h, s.ObservedAt)}
		if hs.Active {
			for i, b := range backups {
				matched := slices.Contains(h.Scope.Backups, b.Name) || (h.Scope.Prefix != "" && (prefixContains(h.Scope.Prefix, b.MetadataObject) || prefixContains(h.Scope.Prefix, s.Prefix+"/"+b.Name)))
				for _, r := range h.Scope.Ranges {
					if !b.RestoreTime.Before(r.Start) && !b.RestoreTime.After(r.End) {
						matched = true
					}
				}
				if matched {
					add(i, "hold "+h.Name)
					hs.MatchedBackups++
				}
			}
			for _, r := range h.Scope.Ranges {
				i := baseAt(r.Start)
				if i < 0 {
					out.Gaps = append(out.Gaps, "hold "+h.Name+" has no base at or before its range")
				} else {
					add(i, "PITR base for hold "+h.Name)
					keepBase(i)
				}
			}
		}
		out.Holds = append(out.Holds, hs)
	}
	for i, b := range backups {
		d := BackupDecision{Backup: b, State: "retained", Reasons: reasons[i]}
		if len(d.Reasons) == 0 {
			d.State = "overdue"
			d.Reasons = []string{"outside configured tiers and observed holds; manual review required"}
			out.OverdueBackups++
			out.OverdueBackupBytes += b.Bytes
		}
		out.Backups = append(out.Backups, d)
	}
	for _, c := range chunks {
		d := ChunkDecision{Chunk: c, State: "retained", Reasons: []string{}}
		if out.PITRKeepFrom == nil {
			d.Reasons = append(d.Reasons, "no base identified; preserve PITR objects for investigation")
		} else if pointBefore(*out.PITRKeepFrom, out.PITRKeepIncrement, c.End, c.EndIncrement) {
			d.Reasons = append(d.Reasons, "PITR dependency at or after oldest required base")
		}
		if c.ProviderHold {
			d.Reasons = append(d.Reasons, "provider object hold or retention")
		}
		for _, h := range out.Holds {
			if !h.Active {
				continue
			}
			matched := h.Scope.Prefix != "" && prefixContains(h.Scope.Prefix, c.Name)
			for _, r := range h.Scope.Ranges {
				if c.End.After(r.Start) && c.Start.Before(r.End) {
					matched = true
				}
			}
			if matched {
				d.Reasons = append(d.Reasons, "hold "+h.Name)
			}
		}
		if len(d.Reasons) == 0 {
			d.State = "overdue"
			d.Reasons = []string{"before oldest required base; manual PBM review required"}
			out.OverdueChunkBytes += c.Bytes
		}
		out.Chunks = append(out.Chunks, d)
	}
	if out.PITRKeepFrom != nil {
		end, increment := *out.PITRKeepFrom, out.PITRKeepIncrement
		for _, c := range chunks {
			if !pointBefore(end, increment, c.End, c.EndIncrement) {
				continue
			}
			if pointBefore(end, increment, c.Start, c.StartIncrement) {
				out.Gaps = append(out.Gaps, "observed PITR object ranges contain a gap after "+end.Format(time.RFC3339))
				break
			}
			end, increment = c.End, c.EndIncrement
		}
		if s.ObservedAt.Sub(end) > 15*time.Minute {
			out.Gaps = append(out.Gaps, "observed PITR object ranges do not reach within 15 minutes of observation")
		}
	}
	return out, nil
}
