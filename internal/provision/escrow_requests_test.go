// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestEscrowReviewBindsExactSinksAndRejectsRehashedExpansion(t *testing.T) {
	request, _ := requestFixtureWith(t, func(text string) string {
		return strings.Replace(text, "secretPrefix: ctrldb-staging\n", "secretPrefix: ctrldb-staging-escrow-\n", 1)
	})
	request.BootImage = diskImageFixture(t, request)
	plan, err := Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	original := plan.JSON()
	requests, err := plan.EscrowRequests(request.Now)
	if err != nil || len(requests) != 9 {
		t.Fatal("missing escrow review", err)
	}
	desired, err := host.RenderProvisionedEscrow(request.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range requests {
		ids = append(ids, r.ResourceID)
	}
	if !slices.Equal(ids, []string{"escrow-writer", "escrow-root", "escrow-root-binding", "escrow-pbm", "escrow-pbm-binding", "escrow-keyfile", "escrow-keyfile-binding", "escrow-cakey", "escrow-cakey-binding"}) {
		t.Fatal("escrow order", ids)
	}
	var role HostReadRoleBody
	if json.Unmarshal(requests[0].Body, &role) != nil || role.RoleID != desired.RoleID() || !slices.Equal(role.Role.IncludedPermissions, []string{"secretmanager.versions.add"}) {
		t.Fatal("escrow role scope")
	}
	for i, secret := range desired.Secrets() {
		var body EscrowSecretBody
		var grant EscrowSecretBindingBody
		if json.Unmarshal(requests[1+2*i].Body, &body) != nil || json.Unmarshal(requests[2+2*i].Body, &grant) != nil {
			t.Fatal("escrow body")
		}
		if "projects/"+request.Configuration.Project()+"/secrets/"+body.SecretID != secret.Name || grant.Secret != secret.Name || !slices.Equal(grant.Members, []string{"serviceAccount:" + desired.WriterServiceAccount()}) || grant.Role != "projects/"+request.Configuration.Project()+"/roles/"+desired.RoleID() {
			t.Fatal("escrow sink or grant not bound to reviewed configuration", secret.Key)
		}
	}
	for _, fault := range []string{"reader-permission", "reader-grant", "other-secret", "missing-binding"} {
		t.Run(fault, func(t *testing.T) {
			var wire planWire
			if json.Unmarshal(original, &wire) != nil {
				t.Fatal("plan")
			}
			switch fault {
			case "reader-permission":
				changed := role
				changed.Role.IncludedPermissions = []string{"secretmanager.versions.add", "secretmanager.versions.access"}
				wire.EscrowRequests[0].Body, _ = json.Marshal(changed)
			case "reader-grant":
				var grant EscrowSecretBindingBody
				_ = json.Unmarshal(wire.EscrowRequests[2].Body, &grant)
				grant.Role = "roles/secretmanager.secretAccessor"
				wire.EscrowRequests[2].Body, _ = json.Marshal(grant)
			case "other-secret":
				var body EscrowSecretBody
				_ = json.Unmarshal(wire.EscrowRequests[1].Body, &body)
				body.SecretID = "application-database-password"
				wire.EscrowRequests[1].Body, _ = json.Marshal(body)
			case "missing-binding":
				wire.EscrowRequests = wire.EscrowRequests[:8]
			}
			wire.DocumentSHA256 = ""
			raw, _ := json.Marshal(wire)
			sum := sha256.Sum256(raw)
			wire.DocumentSHA256 = hex.EncodeToString(sum[:])
			raw, _ = json.Marshal(wire)
			if _, err := Parse(raw); err == nil {
				t.Fatal("expanded escrow review accepted")
			}
		})
	}
	if _, err := plan.EscrowRequests(request.Now.Add(request.Configuration.PlanValidity())); err == nil {
		t.Fatal("expired escrow review")
	}
}
