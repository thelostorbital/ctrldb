// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestGoogleEscrowSecretAbsence(t *testing.T) {
	for _, native := range []bool{true, false} {
		for _, fault := range []string{"empty", "unrelated", "present", "project ID", "foreign", "null", "null row", "malformed", "denied", "canceled"} {
			t.Run(map[bool]string{true: "native", false: "legacy"}[native]+"/"+fault, func(t *testing.T) {
				rows := `[]`
				switch fault {
				case "unrelated":
					rows = `[{"name":"projects/123456789/secrets/unrelated-secret"}]`
				case "present":
					rows = `[{"name":"projects/123456789/secrets/example-secret"}]`
				case "project ID":
					rows = `[{"name":"projects/example-project/secrets/unrelated-secret"}]`
				case "foreign":
					rows = `[{"name":"projects/987654321/secrets/unrelated-secret"}]`
				case "null":
					rows = `null`
				case "null row":
					rows = `[null]`
				case "malformed":
					rows = `{`
				}
				calls := 0
				reader := googleEscrowSecretReaderFixture(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					if req.Method != "GET" || req.URL.Host != "secretmanager.googleapis.com" || req.URL.Path != "/v1/projects/example-project/secrets" || req.URL.Query().Get("fields") != googleSecretsProjection || req.URL.Query().Get("pageSize") != "100" {
						t.Fatal("secret scope")
					}
					body, status := `{"secrets":[]}`, 200
					if calls > 1 {
						body = `{"secrets":` + rows + `}`
						if fault == "denied" {
							body, status = `{"error":{"message":"sensitive"}}`, 403
						}
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				}))
				c, _, sdk := googleSnapshotClientFixture(t, reader)
				if !native {
					c.googleIdentity = nil
				}
				scriptResponseSequence(t, sdk, "secrets_list", `[]`, rows)
				if fault == "denied" {
					scriptResponse(t, sdk, "secrets_list.2", "denied", 23)
				}
				c.reuseIdentities()
				p, _ := googleEscrowRoleFixture(t, c)
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				if err := p.escrowSecretAbsent(context.Background(), common, "example-secret"); err != nil {
					t.Fatal("initial absence", err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				err := p.escrowSecretAbsent(withFreshReads(ctx), common, "example-secret")
				if (err == nil) != (fault == "empty" || fault == "unrelated") {
					t.Fatal("absence boundary", err)
				}
				want := 2
				if fault == "canceled" {
					want = 1
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if native {
					if calls != want || strings.Contains(log, "secrets list") {
						t.Fatal("native fallback/retry", calls, want)
					}
				} else if strings.Count(log, "secrets list") != want {
					t.Fatal("legacy count", log)
				}
				for _, verb := range []string{" create ", " update ", " delete ", "versions access", " set-iam-policy "} {
					if strings.Contains(log, verb) {
						t.Fatal("absence gained mutation or payload access")
					}
				}
			})
		}
	}
}

func TestGoogleEscrowSecretAbsenceReuse(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	calls := secretPagesFixture(t, r, []string{`{}`, `{"secrets":[` + googleSecretItem("example-secret") + `]}`, `{}`}, nil)
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	p, _ := googleEscrowRoleFixture(t, c)
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int, reject bool) {
		t.Helper()
		err := p.escrowSecretAbsent(ctx, common, "example-secret")
		if (err != nil) != reject || *calls != want {
			t.Fatal("reuse/late occupant", err, *calls, want)
		}
	}
	ctx := context.Background()
	check(ctx, 1, false)
	check(ctx, 1, false)
	now = now.Add(readDedupWindow)
	noteProviderMutation("lock")
	check(ctx, 1, false)
	noteProviderMutation("iam")
	check(ctx, 1, false)
	noteProviderMutation("escrow")
	check(ctx, 2, true)
	check(ctx, 2, true)
	check(withFreshReads(ctx), 3, false)
}

func TestGoogleEscrowSecretPreparationOrder(t *testing.T) {
	_, desired := escrowMetadataFixture(t)
	name := desired.Secrets()[0].Name
	id := strings.TrimPrefix(name, "projects/example-project/secrets/")
	for _, fault := range []string{"none", "role drift", "role denied", "present", "secret denied", "invalid key", "invalid id", "malformed", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			calls := []string{}
			role := ""
			reader := googleEscrowSecretReaderFixture(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != "GET" {
					t.Fatal("mutation")
				}
				body, status := role, 200
				switch req.URL.Host {
				case "iam.googleapis.com":
					calls = append(calls, "role")
					if req.URL.Path != "/v1/projects/example-project/roles/ctrldbEscrowWriter" {
						t.Fatal("role path")
					}
					if fault == "role drift" {
						body = strings.ReplaceAll(body, "original-etag", "changed-etag")
					}
					if fault == "role denied" {
						body, status = `{}`, 403
					}
				case "secretmanager.googleapis.com":
					if len(calls) != 1 || calls[0] != "role" {
						t.Fatal("absence before original role")
					}
					calls = append(calls, "list")
					body = `{}`
					if fault == "present" {
						body = `{"secrets":[` + googleSecretItem(id) + `]}`
					}
					if fault == "secret denied" {
						body, status = `{}`, 403
					}
				default:
					t.Fatal("unexpected provider")
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			}))
			c, _, sdk := googleSnapshotClientFixture(t, reader)
			p, raw := googleEscrowRoleFixture(t, c)
			role = raw
			p.escrow.desired = desired
			before := bytes.Clone(p.escrow.roleJSON)
			body := provision.EscrowSecretBody{SecretID: id}
			key := "root"
			if fault == "invalid key" {
				key = "unreviewed"
			}
			if fault == "invalid id" {
				body.SecretID = "unreviewed"
			}
			encoded, _ := json.Marshal(body)
			if fault == "malformed" {
				encoded = []byte(`{`)
			}
			request := provision.ResourceCreationRequest{ResourceID: "escrow-root", Body: encoded}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			err := p.prepareEscrowSecret(ctx, common, request, key)
			if (err == nil) != (fault == "none") {
				t.Fatal("preparation boundary", err)
			}
			want := 2
			switch fault {
			case "invalid key", "invalid id", "malformed", "canceled":
				want = 0
			case "role drift", "role denied":
				want = 1
			}
			if len(calls) != want || !bytes.Equal(before, p.escrow.roleJSON) || p.phase != "" {
				t.Fatal("ordering/state changed", calls)
			}
			if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "secrets ") {
				t.Fatal("legacy secret command")
			}
		})
	}
}

func TestGoogleEscrowSecretInsertionRejectsWrongPhaseBeforeRead(t *testing.T) {
	reader := googleEscrowSecretReaderFixture(t, identityRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("failed approval reached provider")
		return nil, nil
	}))
	c, _, sdk := googleSnapshotClientFixture(t, reader)
	p, _ := googleEscrowRoleFixture(t, c)
	raw, err := p.InsertEscrow(context.Background(), provision.ResourceCreationRequest{ResourceID: "escrow-root"}, "unapproved", nil)
	if err == nil || len(raw) != 0 || !p.failed {
		t.Fatal("invalid insertion approved")
	}
	if len(providerCommandLog(t, sdk)) != 0 {
		t.Fatal("invalid insertion dispatched")
	}
}

func googleEscrowSecretReaderFixture(t *testing.T, service http.RoundTripper) *googleIdentityReader {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "iam.googleapis.com" || req.URL.Host == "secretmanager.googleapis.com" {
			return service.RoundTrip(req)
		}
		return base.RoundTrip(req)
	})
	return r
}
