// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

var applicationAccountID = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

type applicationFirewallBody struct {
	Name                  string   `json:"name"`
	Network               string   `json:"network"`
	Direction             string   `json:"direction"`
	Priority              int      `json:"priority"`
	Disabled              bool     `json:"disabled"`
	SourceServiceAccounts []string `json:"sourceServiceAccounts"`
	TargetServiceAccounts []string `json:"targetServiceAccounts"`
	Allowed               []struct {
		Protocol string   `json:"IPProtocol"`
		Ports    []string `json:"ports"`
	} `json:"allowed"`
	LogConfig struct {
		Enable bool `json:"enable"`
	} `json:"logConfig"`
}

// The initial application path supports explicit same-VPC application
// profiles with same-project VM service accounts. An omitted source would mean
// any IPv4 source to GCP, so empty or unmapped sources must never be rendered.
func renderApplicationFirewall(c config.ProvisioningConfiguration) (*NetworkCreationRequest, error) {
	if c.Revision() == "" {
		return nil, rejected("application manifest required")
	}
	var manifest struct {
		Spec struct {
			Access struct {
				Logging struct {
					Application bool `json:"application"`
				} `json:"firewallLogging"`
				Profiles []struct {
					Name        string   `json:"name"`
					Kind        string   `json:"kind"`
					Role        string   `json:"role"`
					Databases   []string `json:"databases"`
					SourceCIDRs []string `json:"sourceCidrs"`
					Sources     []struct {
						Kind  string `json:"kind"`
						Value string `json:"value"`
					} `json:"sources"`
				} `json:"profiles"`
			} `json:"access"`
		} `json:"spec"`
	}
	if json.Unmarshal(c.Manifest().JSON(), &manifest) != nil || !manifest.Spec.Access.Logging.Application || len(manifest.Spec.Access.Profiles) == 0 {
		return nil, rejected("logged private application profiles required")
	}
	suffix := "@" + c.Project() + ".iam.gserviceaccount.com"
	accounts := []string{}
	seen := map[string]bool{}
	for _, profile := range manifest.Spec.Access.Profiles {
		if profile.Kind != "vpc-app" || (profile.Role != "read" && profile.Role != "readWrite") || len(profile.Databases) == 0 || len(profile.SourceCIDRs) != 0 || len(profile.Sources) == 0 {
			return nil, rejected("application profiles require scoped database access and explicit VM service accounts")
		}
		for _, database := range profile.Databases {
			if database == "admin" || database == "config" || database == "local" {
				return nil, rejected("application profiles cannot grant access to system databases")
			}
		}
		profileSeen := map[string]bool{}
		for _, source := range profile.Sources {
			id, ok := strings.CutSuffix(source.Value, suffix)
			if source.Kind != "service-account" || !ok || !applicationAccountID.MatchString(id) || source.Value == c.HostServiceAccount() || profileSeen[source.Value] {
				return nil, rejected("application sources must be distinct explicit same-project client VM identities")
			}
			profileSeen[source.Value] = true
			if !seen[source.Value] {
				seen[source.Value] = true
				accounts = append(accounts, source.Value)
			}
		}
	}
	if len(accounts) > 10 {
		return nil, rejected("application firewall supports at most ten distinct source identities")
	}
	sort.Strings(accounts)
	body := applicationFirewallBody{Name: c.Instance() + "-app", Network: "projects/" + c.Project() + "/global/networks/" + c.Network(), Direction: "INGRESS", Priority: 1000, SourceServiceAccounts: accounts, TargetServiceAccounts: []string{c.HostServiceAccount()}}
	body.Allowed = append(body.Allowed, struct {
		Protocol string   `json:"IPProtocol"`
		Ports    []string `json:"ports"`
	}{"tcp", []string{"27017"}})
	body.LogConfig.Enable = true
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, rejected("application firewall encoding")
	}
	return &NetworkCreationRequest{ResourceID: "application-firewall", Collection: "firewalls", Project: c.Project(), DependsOn: []string{"network", "host-identity", "instance"}, Body: encoded}, nil
}

// ApplicationServiceAccounts are the distinct, sorted application client
// service accounts named by the manifest's application profiles. A plan
// requires each to exist already; CtrlDB never creates them.
func ApplicationServiceAccounts(c config.ProvisioningConfiguration) ([]string, error) {
	request, err := renderApplicationFirewall(c)
	if err != nil {
		return nil, err
	}
	var body applicationFirewallBody
	if json.Unmarshal(request.Body, &body) != nil {
		return nil, rejected("application firewall encoding")
	}
	return body.SourceServiceAccounts, nil
}

// validateApplicationIdentities refuses a plan whose application sources name
// a service account absent from the fresh inventory. The application firewall
// and the CA certificate grant need the existing identity; without it the
// apply would stop at credential escrow after creating the VM.
func validateApplicationIdentities(c config.ProvisioningConfiguration, v observation.ProvisioningInventory) error {
	accounts, err := ApplicationServiceAccounts(c)
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if !slices.ContainsFunc(v.Resources(), func(r observation.Resource) bool {
			return r.Kind == observation.ResourceServiceAccount && r.Name == account && r.Location == "global"
		}) {
			return rejected("application service account " + account + " does not exist; create it before planning")
		}
	}
	return nil
}

// ApplicationFirewallRequest is a detached network review only. Application
// identity incarnation, same-VPC attachment, IAM control, TLS, database grants,
// current permissions and continuous ownership remain execution prerequisites.
func (p Plan) ApplicationFirewallRequest(at time.Time) (NetworkCreationRequest, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return NetworkCreationRequest{}, rejected("application firewall review unavailable or expired")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || wire.ApplicationFirewall == nil {
		return NetworkCreationRequest{}, rejected("application firewall review missing")
	}
	return *wire.ApplicationFirewall, nil
}
