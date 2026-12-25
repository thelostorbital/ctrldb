// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostlock_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

// Use the production control-plane writer, not a second test implementation
// of its sealing algorithm. This guards the independent host reader contract.
func releasedFixture(t *testing.T) []byte {
	t.Helper()
	_, raw, err := control.SealLockRecordV2(control.LockRecordV2{
		Schema: control.LockRecordSchemaV2, Project: "example-project",
		Environment: "example-environment", State: control.LockStateReleased,
		Readers: []string{}, CLIVersion: "v0.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestHostReaderAcceptsControlPlaneReleasedV2(t *testing.T) {
	raw := releasedFixture(t)
	r, err := hostlock.ParseReleased(raw, "example-project", "example-environment")
	sum := sha256.Sum256(raw)
	if err != nil || r.SHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("canonical released V2 was not accepted", err)
	}
	raw[0] ^= 1
	if r.SHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("observation aliases caller bytes")
	}
	if (hostlock.Released{}).SHA256() != "" {
		t.Fatal("zero observation has evidence")
	}
}

func TestHostReaderRefusesUnsupportedOrAmbiguousLockRecords(t *testing.T) {
	raw := releasedFixture(t)
	change := func(from, to string) []byte { return bytes.Replace(raw, []byte(from), []byte(to), 1) }
	insert := func(field string) []byte { return append([]byte("{"+field+","), raw[1:]...) }
	cases := map[string][]byte{
		"missing":               nil,
		"oversize":              bytes.Repeat([]byte(" "), (64<<10)+1),
		"legacy":                change("lock/v2", "lock/v1"),
		"future":                change("lock/v2", "lock/v3"),
		"held":                  change(`"state":"released"`, `"state":"held"`),
		"unknown-state":         change(`"state":"released"`, `"state":"available"`),
		"excluded":              change(`"excludesHostAutomations":false`, `"excludesHostAutomations":true`),
		"missing-exclusion":     change(`"excludesHostAutomations":false,`, ``),
		"null-exclusion":        change(`"excludesHostAutomations":false`, `"excludesHostAutomations":null`),
		"null-readers":          change(`"readers":[]`, `"readers":null`),
		"missing-readers":       change(`"readers":[],`, ``),
		"nonempty-readers":      change(`"readers":[]`, `"readers":["reader"]`),
		"foreign-project":       change("example-project", "other-project"),
		"foreign-environment":   change("example-environment", "other-environment"),
		"missing-version":       change(`"cliVersion":"v0.0.0-test",`, ``),
		"empty-version":         change(`"cliVersion":"v0.0.0-test"`, `"cliVersion":""`),
		"unknown":               insert(`"extra":false`),
		"duplicate":             insert(`"state":"released"`),
		"duplicate-conflicting": insert(`"state":"held"`),
		"held-field":            insert(`"acquisitionId":"` + strings.Repeat("a", 32) + `"`),
		"empty-held-field":      insert(`"operationId":""`),
		"null-holder":           insert(`"holder":null`),
		"trailing-value":        append(bytes.Clone(raw), []byte(`{}`)...),
		"trailing-space":        append(bytes.Clone(raw), '\n'),
		"bad-hash":              change(`"recordSha256":"`, `"recordSha256":"0`),
	}
	var wire map[string]any
	if json.Unmarshal(raw, &wire) != nil {
		t.Fatal("fixture")
	}
	reordered, err := json.Marshal(wire)
	if err != nil || bytes.Equal(raw, reordered) {
		t.Fatal("reordered fixture")
	}
	cases["noncanonical-order"] = reordered
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			result, err := hostlock.ParseReleased(data, "example-project", "example-environment")
			if err == nil || result.SHA256() != "" {
				t.Fatal("unsafe record issued released evidence")
			}
		})
	}
	for _, scope := range [][2]string{{"", "example-environment"}, {"example-project", ""}, {"example-project", "bad/shape"}} {
		if r, err := hostlock.ParseReleased(raw, scope[0], scope[1]); err == nil || r.SHA256() != "" {
			t.Fatal("invalid independent scope")
		}
	}
}
