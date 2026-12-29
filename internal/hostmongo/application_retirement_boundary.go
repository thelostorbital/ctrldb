// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ObserveApplicationRetirementBoundary requires explicitly expected retirement
// metadata for each retired slot. Ordinary slots keep the original strict
// parser; missing, foreign or changed metadata never falls back to that parser.
// Like the ordinary boundary, this is read evidence, not administrative custody
// or authority to reap, restore roles or change credentials.
func ObserveApplicationRetirementBoundary(ctx context.Context, id Identity, ca []byte, password host.Secret, operation string, users []ApplicationUser, retirements []ApplicationRetirementUser) (result ApplicationAdministrativeBoundary, err error) {
	if ctx == nil || ctx.Err() != nil || len(retirements) == 0 || !validAdministrativeUsers(operation, users) || !validRetirementInventory(users, retirements) {
		return result, errApplicationAccess
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return result, errApplicationAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, closeClient, err := connect(ctx, opts)
	if err != nil {
		return result, errApplicationAccess
	}
	defer func() {
		if closeClient() != nil {
			result, err = ApplicationAdministrativeBoundary{}, errApplicationAccess
		}
	}()
	return observeApplicationBoundaryWithRetirements(ctx, client.Database("admin"), id, operation, users, retirements)
}

func validRetirementInventory(users []ApplicationUser, retirements []ApplicationRetirementUser) bool {
	if len(retirements) > len(users) {
		return false
	}
	seen := map[string]bool{}
	for _, r := range retirements {
		if !r.valid() || seen[r.User.Name] {
			return false
		}
		seen[r.User.Name] = true
		found := false
		for _, u := range users {
			if u.Name == r.User.Name {
				if u.Role != r.User.Role || u.OperationID != r.User.OperationID || !slices.Equal(u.Databases, r.User.Databases) {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func observeInventoryApplicationUser(ctx context.Context, admin *mongo.Database, user ApplicationUser, retirements []ApplicationRetirementUser) (ApplicationUserState, error) {
	for _, retired := range retirements {
		if retired.User.Name == user.Name {
			return observeApplicationRetirementUser(ctx, admin, retired)
		}
	}
	return observeApplicationUser(ctx, admin, user)
}
