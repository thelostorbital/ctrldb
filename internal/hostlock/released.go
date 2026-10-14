// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostlock provides the deliberately narrow V2 released-lock reader
// used by host automation. A parsed record is an observation, never a permit
// to dispatch work: provider identity, freshness and exclusion are separate.
package hostlock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

var ErrUnavailable = errors.New("host automation environment lock unavailable or not released")

var environmentPattern = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// This is the canonical released subset of control.LockRecordV2. Held-only
// fields are deliberately unrepresentable and therefore rejected, even when
// empty. Keep the cross-package writer/reader compatibility test with changes.
type releasedWire struct {
	Schema                  string   `json:"schema"`
	Project                 string   `json:"project"`
	Environment             string   `json:"environment"`
	State                   string   `json:"state"`
	ExcludesHostAutomations bool     `json:"excludesHostAutomations"`
	Readers                 []string `json:"readers"`
	CLIVersion              string   `json:"cliVersion"`
	RecordSHA256            string   `json:"recordSha256"`
}

// Released retains only the digest of exact canonical bytes. It confers no
// ownership, lease, remote identity or authority to start a host operation.
type Released struct{ digest string }

func (r Released) SHA256() string { return r.digest }

// ParseReleased accepts only the canonical, correctly sealed released V2
// record for an independently selected project and environment. All held,
// legacy, unknown, duplicate, incomplete and noncanonical records fail closed.
func ParseReleased(raw []byte, project, environment string) (Released, error) {
	if len(raw) == 0 || len(raw) > 64<<10 || project == "" || !environmentPattern.MatchString(environment) {
		return Released{}, ErrUnavailable
	}
	var r releasedWire
	if json.Unmarshal(raw, &r) != nil || r.Schema != "ctrldb.ctrlboard.dev/lock/v2" || r.Project != project || r.Environment != environment || r.State != "released" || r.ExcludesHostAutomations || r.Readers == nil || len(r.Readers) != 0 || r.CLIVersion == "" {
		return Released{}, ErrUnavailable
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Released{}, ErrUnavailable
	}
	sealed := r.RecordSHA256
	r.RecordSHA256 = ""
	unsigned, err := json.Marshal(r)
	if err != nil {
		return Released{}, ErrUnavailable
	}
	sum := sha256.Sum256(unsigned)
	if sealed != hex.EncodeToString(sum[:]) {
		return Released{}, ErrUnavailable
	}
	digest := sha256.Sum256(raw)
	return Released{hex.EncodeToString(digest[:])}, nil
}
