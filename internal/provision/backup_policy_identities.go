// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"slices"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func backupPolicyServiceAccounts(c config.ProvisioningConfiguration) ([]string, error) {
	var manifest struct {
		Spec struct {
			GCP struct {
				Identity struct{ OperatorServiceAccount, DestructiveIdentity string }
			}
		}
	}
	if c.Revision() == "" || json.Unmarshal(c.Manifest().JSON(), &manifest) != nil {
		return nil, rejected("backup policy identity manifest required")
	}
	identity := manifest.Spec.GCP.Identity
	if identity.OperatorServiceAccount == "" || identity.DestructiveIdentity == "" {
		return nil, rejected("backup policy identities required")
	}
	accounts := []string{identity.OperatorServiceAccount}
	if identity.DestructiveIdentity != "user" {
		accounts = append(accounts, identity.DestructiveIdentity)
	}
	slices.Sort(accounts)
	return slices.Compact(accounts), nil
}

// PrerequisiteServiceAccounts lists existing manifest identities needed by
// application access and backup policy verification. CtrlDB does not create
// these accounts. Existence does not establish their permissions.
func PrerequisiteServiceAccounts(c config.ProvisioningConfiguration) ([]string, error) {
	accounts, err := ApplicationServiceAccounts(c)
	if err != nil {
		return nil, err
	}
	backup, err := backupPolicyServiceAccounts(c)
	if err != nil {
		return nil, err
	}
	accounts = append(accounts, backup...)
	slices.Sort(accounts)
	return slices.Compact(accounts), nil
}

// Backup policy explanations require resolvable principals even in user
// mutation mode. Refuse absent identities before creating infrastructure;
// apply still verifies the complete current allow/deny policy matrix.
func validateBackupPolicyIdentities(c config.ProvisioningConfiguration, v observation.ProvisioningInventory) error {
	accounts, err := backupPolicyServiceAccounts(c)
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if !slices.ContainsFunc(v.Resources(), func(r observation.Resource) bool {
			return r.Kind == observation.ResourceServiceAccount && r.Name == account && r.Project == c.Project() && r.Location == "global"
		}) {
			return rejected("backup policy service account " + account + " is absent from project inventory; provide an existing identity before planning")
		}
	}
	return nil
}
