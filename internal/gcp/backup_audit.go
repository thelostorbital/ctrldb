// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
)

var auditServiceName = regexp.MustCompile(`^[a-z][a-z0-9.-]*\.googleapis\.com(/mcp)?$`)

type backupAuditAncestor struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}
type backupAuditLog struct {
	Type       string   `json:"logType"`
	Exemptions []string `json:"exemptedMembers,omitempty"`
}
type backupAuditConfig struct {
	Service string           `json:"service"`
	Logs    []backupAuditLog `json:"auditLogConfigs"`
}
type backupAuditPolicy struct {
	Etag    string              `json:"etag"`
	Configs []backupAuditConfig `json:"auditConfigs,omitempty"`
}

// BackupAuditObservation covers configuration across the complete observed
// project ancestry. It does not prove log delivery, retention, sink routing,
// permission propagation, or authority to change the project policy.
type BackupAuditObservation struct {
	ProjectNumber, SHA256 string
	ObservedAt            time.Time
}

func backupAuditExactJSON(raw []byte, keys string) bool {
	var value any
	if len(raw) > 256<<10 || json.Unmarshal(raw, &value) != nil {
		return false
	}
	allowed := strings.Fields(keys)
	var check func(any, int) bool
	check = func(v any, depth int) bool {
		if v == nil || depth > 8 {
			return false
		}
		switch item := v.(type) {
		case map[string]any:
			for key, child := range item {
				if !slices.Contains(allowed, key) || !check(child, depth+1) {
					return false
				}
			}
		case []any:
			if len(item) > 2048 {
				return false
			}
			for _, child := range item {
				if !check(child, depth+1) {
					return false
				}
			}
		}
		return true
	}
	return check(value, 0)
}

func parseBackupAncestry(raw []byte, common commandContext) ([]backupAuditAncestor, error) {
	var items []backupAuditAncestor
	if decodeNetworkProviderJSON(raw, &items) != nil || !backupAuditExactJSON(raw, "id type") || len(items) == 0 || len(items) > 12 {
		return nil, errBackupDeny
	}
	if items[0].Type != "project" || (items[0].ID != common.project && items[0].ID != common.projectNumber) {
		return nil, errBackupDeny
	}
	seen := map[string]bool{}
	for i, item := range items {
		key := item.Type + "/" + item.ID
		if seen[key] {
			return nil, errBackupDeny
		}
		seen[key] = true
		if i == 0 {
			continue
		}
		if !iamUniqueIDPattern.MatchString(item.ID) || (item.Type != "folder" && item.Type != "organization") || (item.Type == "organization" && i != len(items)-1) {
			return nil, errBackupDeny
		}
	}
	if len(items) > 1 && items[len(items)-1].Type != "organization" {
		return nil, errBackupDeny
	}
	return items, nil
}

func parseBackupAuditPolicy(raw []byte) (backupAuditPolicy, error) {
	var p backupAuditPolicy
	if decodeNetworkProviderJSON(raw, &p) != nil || !backupAuditExactJSON(raw, "etag auditConfigs service auditLogConfigs logType exemptedMembers") || !iamEtagPattern.MatchString(p.Etag) {
		return backupAuditPolicy{}, errBackupDeny
	}
	services := map[string]bool{}
	for i := range p.Configs {
		config := &p.Configs[i]
		if services[config.Service] || (config.Service != "allServices" && !auditServiceName.MatchString(config.Service)) || len(config.Logs) == 0 {
			return backupAuditPolicy{}, errBackupDeny
		}
		services[config.Service] = true
		types := map[string]bool{}
		for j := range config.Logs {
			log := &config.Logs[j]
			if types[log.Type] || !slices.Contains([]string{"ADMIN_READ", "DATA_READ", "DATA_WRITE"}, log.Type) {
				return backupAuditPolicy{}, errBackupDeny
			}
			types[log.Type] = true
			slices.Sort(log.Exemptions)
			for k, member := range log.Exemptions {
				if !iamMemberValuePattern.MatchString(member) || (k > 0 && member == log.Exemptions[k-1]) {
					return backupAuditPolicy{}, errBackupDeny
				}
			}
		}
		slices.SortFunc(config.Logs, func(a, b backupAuditLog) int { return strings.Compare(a.Type, b.Type) })
	}
	slices.SortFunc(p.Configs, func(a, b backupAuditConfig) int { return strings.Compare(a.Service, b.Service) })
	return p, nil
}

func backupAuditCoverage(policies []backupAuditPolicy) bool {
	return auditCoverage(policies, map[string][]string{"storage.googleapis.com": {"ADMIN_READ", "DATA_WRITE"}, "secretmanager.googleapis.com": {"DATA_READ", "DATA_WRITE"}})
}

func auditCoverage(policies []backupAuditPolicy, required map[string][]string) bool {
	if len(required) == 0 {
		return false
	}
	enabled := map[string]bool{}
	for _, p := range policies {
		for _, config := range p.Configs {
			for service, types := range required {
				if config.Service != service && config.Service != "allServices" {
					continue
				}
				for _, log := range config.Logs {
					if slices.Contains(types, log.Type) {
						// Exemptions accumulate across both service defaults and ancestors.
						if len(log.Exemptions) > 0 {
							return false
						}
						enabled[service+"/"+log.Type] = true
					}
				}
			}
		}
	}
	for service, types := range required {
		for _, kind := range types {
			if !enabled[service+"/"+kind] {
				return false
			}
		}
	}
	return true
}

func (client *ReadClient) readBackupAuditSnapshot(ctx context.Context, common commandContext) (string, error) {
	return client.readAuditSnapshot(ctx, common, backupAuditCoverage)
}

func (client *ReadClient) readAuditSnapshot(ctx context.Context, common commandContext, covered func([]backupAuditPolicy) bool) (string, error) {
	readAncestry := func() ([]backupAuditAncestor, error) {
		ancestry, err := client.readProjectAncestry(ctx, common, "BackupAuditAncestry")
		if err != nil {
			return nil, errBackupDeny
		}
		return ancestry, nil
	}
	before, err := readAncestry()
	if err != nil {
		return "", err
	}
	policies := make([]backupAuditPolicy, 0, len(before))
	for _, ancestor := range before {
		args := []string{"projects", "get-iam-policy", common.project}
		switch ancestor.Type {
		case "folder":
			args = []string{"resource-manager", "folders", "get-iam-policy", ancestor.ID}
		case "organization":
			args = []string{"organizations", "get-iam-policy", ancestor.ID}
		}
		args = append(args, "--format=json(etag,auditConfigs)")
		var raw []byte
		switch ancestor.Type {
		case "project":
			raw, err = client.readProjectPolicy(ctx, common, projectPolicyAudit)
		case "organization":
			raw, err = client.readOrganizationPolicy(ctx, common, ancestor.ID, projectPolicyAudit)
		default:
			raw, err = client.run(ctx, "BackupAuditPolicy", globalArguments(common, args...))
		}
		if err != nil {
			return "", errBackupDeny
		}
		p, err := parseBackupAuditPolicy(raw)
		if err != nil {
			return "", err
		}
		policies = append(policies, p)
	}
	after, err := readAncestry()
	if err != nil || !slices.Equal(before, after) || !covered(policies) {
		return "", errBackupDeny
	}
	data, err := json.Marshal(struct {
		Ancestors []backupAuditAncestor
		Policies  []backupAuditPolicy
	}{before, policies})
	if err != nil {
		return "", errBackupDeny
	}
	return backupHash(data), nil
}

// ObserveBackupAudit reads every ancestor, never treating a permission failure
// or omitted parent as evidence that no inherited exemption exists.
func (client *ReadClient) ObserveBackupAudit(ctx context.Context, account string, r BackupDenyRequest) (BackupAuditObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return BackupAuditObservation{}, errBackupDeny
	}
	if _, err := backupTarget(r); err != nil {
		return BackupAuditObservation{}, err
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return BackupAuditObservation{}, errBackupDeny
	}
	ctx, cancel := context.WithTimeout(ctx, client.evidenceTTL)
	defer cancel()
	c := r.Configuration
	common, _, err := client.readIdentity(ctx, commandContext{account: account, project: c.Project(), region: c.Region(), zone: c.Zone()})
	if err != nil || common.projectNumber != r.ProjectNumber {
		return BackupAuditObservation{}, errBackupDeny
	}
	before, err := client.readBackupAuditSnapshot(ctx, common)
	if err != nil {
		return BackupAuditObservation{}, err
	}
	after, err := client.readBackupAuditSnapshot(ctx, common)
	finished := client.clock().UTC()
	if err != nil || before != after || ctx.Err() != nil || finished.Before(started) || !finished.Before(started.Add(client.evidenceTTL)) {
		return BackupAuditObservation{}, errBackupDeny
	}
	return BackupAuditObservation{common.projectNumber, before, started}, nil
}
