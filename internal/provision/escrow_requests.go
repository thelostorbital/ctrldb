// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

// EscrowSecretBody is the exact Secret Manager create request. The secret has
// no payload; the original host adds one version later under a signed permit.
type EscrowSecretBody struct {
	SecretID string `json:"secretId"`
	Secret   struct {
		Labels      map[string]string `json:"labels"`
		Replication struct {
			UserManaged struct {
				Replicas []EscrowReplica `json:"replicas"`
			} `json:"userManaged"`
		} `json:"replication"`
	} `json:"secret"`
}
type EscrowReplica struct {
	Location string `json:"location"`
}

// EscrowSecretBindingBody is the only direct grant on one original secret:
// the reviewed add-only role for the host identity. No reader is granted.
type EscrowSecretBindingBody struct {
	Secret  string   `json:"secret"`
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

// EscrowKeys fixes request order; it matches host.RenderProvisionedEscrow.
var EscrowKeys = []string{"root", "pbm", "keyfile", "cakey"}

func renderEscrowRequests(c config.ProvisioningConfiguration, marker string) ([]ResourceCreationRequest, error) {
	if c.Revision() == "" || marker == "" {
		return nil, rejected("escrow ownership missing")
	}
	escrow, err := host.RenderProvisionedEscrow(c)
	if err != nil {
		return nil, rejected("escrow configuration unsupported")
	}
	// Title and description match the IAM catalog definition that escrow
	// readiness enforces; the provider rejects any drift before dispatch.
	role := HostReadRoleBody{RoleID: escrow.RoleID()}
	role.Role.Title, role.Role.Description, role.Role.Stage = "CtrlDB escrow writer "+c.Environment(), "CtrlDB add-only escrow secret version writer for "+c.Environment()+" (ctrldb.ctrlboard.dev/iam-catalog/d159-v2)", "GA"
	role.Role.IncludedPermissions = []string{"secretmanager.versions.add"}
	raw, err := json.Marshal(role)
	if err != nil {
		return nil, err
	}
	requests := []ResourceCreationRequest{{ResourceID: "escrow-writer", Collection: "roles", Project: c.Project(), DependsOn: []string{"host-identity"}, IndirectResources: []string{"Google-managed deleted-role metadata"}, Body: raw}}
	secrets := escrow.Secrets()
	if len(secrets) != len(EscrowKeys) {
		return nil, rejected("escrow configuration unsupported")
	}
	for i, secret := range secrets {
		if secret.Key != EscrowKeys[i] {
			return nil, rejected("escrow configuration unsupported")
		}
		body := EscrowSecretBody{SecretID: strings.TrimPrefix(secret.Name, "projects/"+c.Project()+"/secrets/")}
		body.Secret.Labels = map[string]string{"managed-by": "ctrldb", "environment": c.Environment(), "purpose": "escrow"}
		for _, region := range escrow.ReplicationRegions() {
			body.Secret.Replication.UserManaged.Replicas = append(body.Secret.Replication.UserManaged.Replicas, EscrowReplica{region})
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		requests = append(requests, ResourceCreationRequest{ResourceID: "escrow-" + secret.Key, Collection: "secrets", Project: c.Project(), DependsOn: []string{"escrow-writer"}, IndirectResources: []string{"secret versions added by the original host"}, Body: raw})
		binding := EscrowSecretBindingBody{Secret: secret.Name, Role: "projects/" + c.Project() + "/roles/" + escrow.RoleID(), Members: []string{"serviceAccount:" + escrow.WriterServiceAccount()}}
		raw, err = json.Marshal(binding)
		if err != nil {
			return nil, err
		}
		requests = append(requests, ResourceCreationRequest{ResourceID: "escrow-" + secret.Key + "-binding", Collection: "secretIamPolicy", Project: c.Project(), DependsOn: []string{"escrow-" + secret.Key, "escrow-writer", "host-identity"}, Body: raw})
	}
	return requests, nil
}

// EscrowRequests returns the reviewed role, four secrets and their direct
// writer grants in dispatch order. Existing resources are never adopted here.
func (p Plan) EscrowRequests(at time.Time) ([]ResourceCreationRequest, error) {
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" {
		return nil, rejected("escrow review expired or unavailable")
	}
	var w planWire
	if json.Unmarshal(p.encoded, &w) != nil || len(w.EscrowRequests) != 1+2*len(EscrowKeys) {
		return nil, rejected("escrow review missing; regenerate the plan")
	}
	return w.EscrowRequests, nil
}
