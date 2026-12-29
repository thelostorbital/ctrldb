// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestGoogleIdentityRejectsAliasedUserinfo(t *testing.T) {
	for _, raw := range []string{
		`{"Email":"operator@example.com","verified_email":true}`,
		`{"email":"other@example.com","Email":"operator@example.com","verified_email":true}`,
		`{"email":"operator@example.com","Verified_email":true}`,
		`{"email":"operator@example.com","verified_email":false,"Verified_email":true}`,
	} {
		r, calls := identityReaderFixture(t, raw, identityProjectFixture, 200)
		_, err := r.Read(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
		if err == nil {
			t.Error("aliased user identity accepted")
		}
		if calls[0] != 1 || calls[1] != 1 || calls[2] != 0 {
			t.Error("project read preceded exact identity validation")
		}
	}
}

func TestGoogleIdentityRejectsAliasedCredentialsBeforeNetwork(t *testing.T) {
	cases := map[string]string{}
	for _, key := range []string{"type", "client_id", "client_secret", "refresh_token", "quota_project_id"} {
		cases[key] = strings.Replace(identityADCFixture, `"`+key+`":`, `"`+strings.ToUpper(key)+`":`, 1)
	}
	for name, fields := range map[string]string{
		"account":        `"Account":"operator@example.com",`,
		"mixed account":  `"account":"other@example.com","Account":"operator@example.com",`,
		"universe":       `"Universe_domain":"googleapis.com",`,
		"mixed universe": `"universe_domain":"example.invalid","Universe_domain":"googleapis.com",`,
		"mixed quota":    `"quota_project_id":"other-project",`,
	} {
		raw := strings.Replace(identityADCFixture, `{`, `{`+fields, 1)
		if name == "mixed quota" {
			raw = strings.Replace(raw, `"quota_project_id":"example-project"`, `"Quota_project_id":"example-project"`, 1)
		}
		cases[name] = raw
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			r, calls := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			if err := os.WriteFile(r.filename, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := r.Read(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
			if err == nil || *calls != [3]int{} {
				t.Fatal("aliased credentials reached the network or were accepted")
			}
		})
	}
}

func TestGoogleIdentityProjectAliasesRemainRejected(t *testing.T) {
	for _, raw := range []string{
		`{"projectId":"example-project","ProjectNumber":"123456789","lifecycleState":"ACTIVE"}`,
		`{"projectId":"example-project","projectNumber":"987654321","ProjectNumber":"123456789","lifecycleState":"ACTIVE"}`,
	} {
		r, calls := identityReaderFixture(t, identityUserFixture, raw, 200)
		_, err := r.Read(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
		if err == nil || *calls != [3]int{1, 1, 1} {
			t.Fatal("aliased project identity accepted or retried")
		}
	}
}

func TestGoogleIdentityPreservesCanonicalOptionalCredentials(t *testing.T) {
	for _, fields := range []string{``, `"account":"operator@example.com","universe_domain":"googleapis.com",`, `"account":null,"universe_domain":null,`, `"account":"","universe_domain":"",`} {
		r, calls := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		raw := strings.Replace(identityADCFixture, `{`, `{`+fields, 1)
		if err := os.WriteFile(r.filename, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := r.Read(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"})
		if err != nil || got.Account != "operator@example.com" || got.ProjectNumber != "123456789" || *calls != [3]int{1, 1, 1} {
			t.Fatal("canonical optional credential behavior changed", err)
		}
	}
}

func TestGoogleIdentityCachedCredentialsDoNotBypassExactKeys(t *testing.T) {
	r, calls := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	target := googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}
	if _, err := r.Read(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	before := *calls
	raw := strings.Replace(identityADCFixture, `{`, `{"account":"other@example.com","Account":"operator@example.com",`, 1)
	if err := os.WriteFile(r.filename, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(context.Background(), target); err == nil || *calls != before {
		t.Fatal("cached credentials bypassed exact field validation")
	}
}
