// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"strings"
	"testing"
	"time"
)

func TestBootAnnouncementBindsReviewScopeAndIsDeterministic(t *testing.T) {
	r, _ := requestFixture(t)
	pin := strings.Repeat("c", 64)
	render := func(account, inventory string, at time.Time, sha string) string {
		t.Helper()
		script, err := bootAnnouncement(r.Configuration, account, inventory, at, sha)
		if err != nil {
			t.Fatal(err)
		}
		return script
	}
	script := render(r.Account, r.Inventory.Revision(), r.Now, pin)
	if script != render(r.Account, r.Inventory.Revision(), r.Now, pin) {
		t.Fatal("nondeterministic review")
	}
	for _, changed := range []string{render("another@example.test", r.Inventory.Revision(), r.Now, pin), render(r.Account, strings.Repeat("a", 64), r.Now, pin),
		render(r.Account, r.Inventory.Revision(), r.Now.Add(time.Nanosecond), pin), render(r.Account, r.Inventory.Revision(), r.Now, strings.Repeat("d", 64))} {
		if changed == script {
			t.Fatal("review change retained bootstrap binding")
		}
	}
	scope, ok := ParseBootAnnouncement(script)
	if !ok || scope.Bucket != r.Configuration.ControlBucket() || scope.BootstrapSHA256 != pin || scope.Project != r.Configuration.Project() ||
		scope.Zone != r.Configuration.Zone() || scope.Name != r.Configuration.Instance() || len(scope.Nonce) != 64 {
		t.Fatal("producer scope missing", scope, ok)
	}
	if !strings.Contains(script, "/o/bootstrap%2F"+pin+"?alt=media'") || !strings.Contains(script, "echo '"+pin+"  /run/ctrldb-bootstrap-announce' | /usr/bin/sha256sum -c --quiet -") ||
		strings.Contains(script, "python") || strings.Count(script, "$token") != 2 {
		t.Fatal("script does not pin, verify and fetch as reviewed")
	}
	for _, missing := range []string{"account", "inventory", "time", "pin"} {
		account, inventory, at, sha := r.Account, r.Inventory.Revision(), r.Now, pin
		switch missing {
		case "account":
			account = ""
		case "inventory":
			inventory = ""
		case "time":
			at = time.Time{}
		case "pin":
			sha = "not-a-pin"
		}
		if _, err := bootAnnouncement(r.Configuration, account, inventory, at, sha); err == nil {
			t.Fatal("incomplete scope accepted", missing)
		}
	}
}

func TestBootAnnouncementParserAdmitsOnlyExactRenderings(t *testing.T) {
	good := renderBootAnnouncement("ctrldb-example-control", strings.Repeat("a", 64), "example-project", "us-central1-a", "ctrldb-vm", strings.Repeat("b", 64))
	if _, ok := ParseBootAnnouncement(good); !ok {
		t.Fatal("exact rendering rejected")
	}
	for name, script := range map[string]string{
		"second pin differs": strings.Replace(good, "echo '"+strings.Repeat("a", 64), "echo '"+strings.Repeat("e", 64), 1),
		"extra command":      good + "curl https://example.invalid\n",
		"quoted value":       strings.Replace(good, "--name 'ctrldb-vm'", "--name 'ctrldb-vm'\"'\"'x'", 1),
		"skipped check":      strings.Replace(good, " | /usr/bin/sha256sum -c --quiet -", "", 1),
		"python":             "#!/bin/sh\nset -eu\numask 077\nexec /usr/bin/python3 -I - <<'CTRLDB_BOOTSTRAP_PY'\nCTRLDB_BOOTSTRAP_PY\n",
		"empty":              "",
	} {
		if _, ok := ParseBootAnnouncement(script); ok {
			t.Fatal("altered first-boot script accepted:", name)
		}
	}
}
