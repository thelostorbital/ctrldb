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
	render := func(account, inventory string, at time.Time) string {
		t.Helper()
		script, err := bootAnnouncement(r.Configuration, account, inventory, at)
		if err != nil {
			t.Fatal(err)
		}
		return script
	}
	script := render(r.Account, r.Inventory.Revision(), r.Now)
	if script != render(r.Account, r.Inventory.Revision(), r.Now) {
		t.Fatal("nondeterministic review")
	}
	for _, changed := range []string{render("another@example.test", r.Inventory.Revision(), r.Now), render(r.Account, strings.Repeat("a", 64), r.Now), render(r.Account, r.Inventory.Revision(), r.Now.Add(time.Nanosecond))} {
		if changed == script {
			t.Fatal("review change retained bootstrap binding")
		}
	}
	if !strings.Contains(script, "/usr/bin/python3 -I -") || !strings.Contains(script, "PROJECT=\""+r.Configuration.Project()+"\"") || !strings.Contains(script, "NAME=\""+r.Configuration.Instance()+"\"") {
		t.Fatal("producer scope missing")
	}
	for _, missing := range []string{"account", "inventory", "time"} {
		account, inventory, at := r.Account, r.Inventory.Revision(), r.Now
		switch missing {
		case "account":
			account = ""
		case "inventory":
			inventory = ""
		case "time":
			at = time.Time{}
		}
		if _, err := bootAnnouncement(r.Configuration, account, inventory, at); err == nil {
			t.Fatal("incomplete scope accepted")
		}
	}
}
