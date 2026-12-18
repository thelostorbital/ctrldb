// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostcatalog

import (
	"strconv"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostsession"
)

// The host request may expire up to hostsession.MaxDuration ahead; a script
// that accepts less refuses a valid request (live attempt 107, 9 Dec 2026).
func TestCatalogApprovalBoundMatchesHostSession(t *testing.T) {
	want := "remaining <= 0 || remaining > " + strconv.FormatInt(hostsession.MaxDuration.Milliseconds(), 10) + ")"
	for _, id := range []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"} {
		script, err := Lookup(id)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(script.Bytes()), want) != 1 || strings.Count(string(script.Bytes()), "remaining >") != 1 {
			t.Fatalf("%s approval bound differs from the host session limit", id)
		}
	}
}

func TestCatalogRejectsUnlistedAndTraversalCommands(t *testing.T) {
	for _, id := range []string{"", "../scripts/mdb-rs-init", "mdb-rs-init.js", "mdb-rs-init;id", "mdb-user-delete", "host-pbm-object-delete"} {
		if _, err := Lookup(id); err == nil {
			t.Fatal("unlisted command accepted")
		}
	}
}
func TestCatalogReturnsDetachedArtifacts(t *testing.T) {
	for _, id := range []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"} {
		script, err := Lookup(id)
		if err != nil {
			t.Fatal(err)
		}
		before := script.SHA256()
		data := script.Bytes()
		data[0] ^= 1
		if script.ID() != id || script.SHA256() != before || len(before) != 64 {
			t.Fatal("catalog content mutated")
		}
		params := script.ParameterNames()
		params[0] = "UNTRUSTED"
		if script.ParameterNames()[0] == "UNTRUSTED" {
			t.Fatal("parameter list aliases state")
		}
	}
}
