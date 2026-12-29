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

// AccessBinding is one role grant on an application access secret.
type AccessBinding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

// AccessSecretBindingBody is the complete direct policy of one access secret:
// the add-only writer role for the host identity and, separately, payload
// access for exactly the reviewed consumer identities.
type AccessSecretBindingBody struct {
	Secret   string          `json:"secret"`
	Bindings []AccessBinding `json:"bindings"`
}

// AccessSecretAccessorRole is the only reader grant on access secrets.
const AccessSecretAccessorRole = "roles/secretmanager.secretAccessor"

// renderAccessRequests continues the escrow chain: the CA secret, then each
// profile's URI secret, each followed by its grant, in reviewed order.
func renderAccessRequests(c config.ProvisioningConfiguration, marker string) ([]ResourceCreationRequest, error) {
	if c.Revision() == "" || marker == "" {
		return nil, rejected("access ownership missing")
	}
	access, err := host.RenderProvisionedAccess(c)
	if err != nil {
		return nil, rejected("application access requires logged vpc-app profiles with scoped databases and same-project service accounts")
	}
	writer := AccessBinding{Role: "projects/" + c.Project() + "/roles/" + access.RoleID(), Members: []string{"serviceAccount:" + access.Writer()}}
	var requests []ResourceCreationRequest
	add := func(kind, secret string, readers []string) error {
		body := EscrowSecretBody{SecretID: strings.TrimPrefix(secret, "projects/"+c.Project()+"/secrets/")}
		body.Secret.Labels = access.Labels()
		for _, region := range access.ReplicationRegions() {
			body.Secret.Replication.UserManaged.Replicas = append(body.Secret.Replication.UserManaged.Replicas, EscrowReplica{region})
		}
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		requests = append(requests, ResourceCreationRequest{ResourceID: kind, Collection: "secrets", Project: c.Project(), DependsOn: []string{"escrow-writer"}, IndirectResources: []string{"secret versions added by the original host"}, Body: raw})
		policy := AccessSecretBindingBody{Secret: secret, Bindings: []AccessBinding{writer, {Role: AccessSecretAccessorRole, Members: readers}}}
		raw, err = json.Marshal(policy)
		if err != nil {
			return err
		}
		requests = append(requests, ResourceCreationRequest{ResourceID: kind + "-binding", Collection: "secretIamPolicy", Project: c.Project(), DependsOn: []string{kind, "escrow-writer", "host-identity"}, Body: raw})
		return nil
	}
	if err := add("access-ca", access.CASecret(), access.CAReaders()); err != nil {
		return nil, err
	}
	for _, p := range access.Profiles() {
		if p.Name == "ca" {
			return nil, rejected("application profile name reserved")
		}
		if err := add("access-"+p.Name, p.Secret, p.Readers); err != nil {
			return nil, err
		}
	}
	return requests, nil
}

// AccessRequests returns the reviewed access secrets and grants in dispatch
// order. Existing resources are never adopted here.
func (p Plan) AccessRequests(at time.Time) ([]ResourceCreationRequest, error) {
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" {
		return nil, rejected("access review expired or unavailable")
	}
	var w planWire
	if json.Unmarshal(p.encoded, &w) != nil || len(w.AccessRequests) < 4 || len(w.AccessRequests)%2 != 0 {
		return nil, rejected("access review missing; regenerate the plan")
	}
	return w.AccessRequests, nil
}
