// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

var identityAccountID = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

type identityCreationBody struct {
	AccountID      string `json:"accountId"`
	ServiceAccount struct {
		DisplayName string `json:"displayName"`
		Description string `json:"description"`
	} `json:"serviceAccount"`
}

func renderIdentityRequests(resources []Resource, marker string) ([]ResourceCreationRequest, error) {
	if marker == "" {
		return nil, rejected("identity ownership context missing")
	}
	var result []ResourceCreationRequest
	seen := map[string]bool{}
	for _, kind := range []string{"host-identity", "transfer-identity"} {
		found := false
		for _, r := range resources {
			if r.ID != kind {
				continue
			}
			id, domain, ok := strings.Cut(r.Name, "@")
			if found || !ok || !identityAccountID.MatchString(id) || domain != r.Project+".iam.gserviceaccount.com" || r.Kind != observation.ResourceServiceAccount || r.Location != "global" || seen[r.Name] {
				return nil, rejected("identity resource scope")
			}
			found = true
			seen[r.Name] = true
			b := identityCreationBody{AccountID: id}
			b.ServiceAccount.DisplayName = "CtrlDB " + kind
			b.ServiceAccount.Description = marker
			raw, err := json.Marshal(b)
			if err != nil {
				return nil, err
			}
			result = append(result, ResourceCreationRequest{ResourceID: kind, Collection: "serviceAccounts", Project: r.Project, DependsOn: []string{}, IndirectResources: []string{"Google-managed service-account keys", "deleted-identity recovery metadata"}, Body: raw})
		}
		if !found {
			return nil, rejected("identity resource missing")
		}
	}
	return result, nil
}

// IdentityRequests returns only exact bodies included in the saved review.
// Legacy reviews are inspectable but require regeneration before identity creation.
func (p Plan) IdentityRequests(at time.Time) ([]ResourceCreationRequest, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return nil, rejected("identity review unavailable or expired")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || len(wire.IdentityRequests) != 2 {
		return nil, rejected("identity review missing")
	}
	return wire.IdentityRequests, nil
}
