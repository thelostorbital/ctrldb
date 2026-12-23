// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// ApplicationRetirementUser pins the exact metadata expected from a separately
// authenticated retirement intent or delegation. It supplies no authority to
// schedule, lock, unlock or otherwise modify a user. LockAfter is a BSON date,
// so the expected UTC timestamp must already have millisecond precision.
type ApplicationRetirementUser struct {
	User                ApplicationUser `json:"user"`
	RotationOperationID string          `json:"rotationOperationId"`
	LockAfter           time.Time       `json:"lockAfter"`
}

func (r ApplicationRetirementUser) valid() bool {
	return r.User.valid() && validApplicationRotationOperation(r.RotationOperationID) && r.RotationOperationID != r.User.OperationID && !r.LockAfter.IsZero() && r.LockAfter.Location() == time.UTC && r.LockAfter.Year() >= 1970 && r.LockAfter.Year() <= 9999 && r.LockAfter.Equal(r.LockAfter.Truncate(time.Millisecond))
}

// ObserveApplicationRetirementUser reads the named user over loopback TLS and
// requires the exact provisioning owner, rotation operation and lock deadline.
// Active and authorization-locked states are distinguished by verified roles,
// never inferred from the deadline. An expired deadline does not prove a lock.
// Absence is an error: there is no retirement metadata to authenticate.
func ObserveApplicationRetirementUser(ctx context.Context, id Identity, ca []byte, password host.Secret, expected ApplicationRetirementUser) (result ApplicationUserState, err error) {
	if ctx == nil || ctx.Err() != nil || !expected.valid() {
		return result, errApplicationAccess
	}
	opts, err := clientOptions(id, ca, password, walltime.Now())
	if err != nil {
		return result, errApplicationAccess
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client, closeClient, err := connect(ctx, opts)
	if err != nil {
		return result, errApplicationAccess
	}
	defer func() {
		if closeClient() != nil {
			result, err = ApplicationUserState{}, errApplicationAccess
		}
	}()
	return observeApplicationRetirementUser(ctx, client.Database("admin"), expected)
}

func observeApplicationRetirementUser(ctx context.Context, admin *mongo.Database, expected ApplicationRetirementUser) (ApplicationUserState, error) {
	if ctx == nil || ctx.Err() != nil || admin == nil || admin.Name() != "admin" || !expected.valid() {
		return ApplicationUserState{}, errApplicationAccess
	}
	raw, err := pbmCommand(ctx, admin, applicationUserInfoCommand(expected.User.Name))
	if err != nil || ctx.Err() != nil {
		return ApplicationUserState{}, errApplicationAccess
	}
	return parseApplicationRetirementUser(raw, expected, walltime.Now())
}

func parseApplicationRetirementUser(raw bson.Raw, expected ApplicationRetirementUser, now time.Time) (ApplicationUserState, error) {
	if !expected.valid() {
		return ApplicationUserState{}, errApplicationAccess
	}
	result, err := parseApplicationUserStateWithCustom(raw, expected.User, now, func(value bson.RawValue) bool {
		custom, err := subdocument(value, "ctrldbOperation ctrldbRotation lockAfter")
		millis, ok := custom["lockAfter"].DateTimeOK()
		return err == nil && len(custom) == 3 && textIs(custom["ctrldbOperation"], expected.User.OperationID) && textIs(custom["ctrldbRotation"], expected.RotationOperationID) && ok && millis == expected.LockAfter.UnixMilli()
	})
	if err != nil || result.State == "absent" {
		return ApplicationUserState{}, errApplicationAccess
	}
	return result, nil
}
