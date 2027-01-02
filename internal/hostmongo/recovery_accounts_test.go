// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"errors"
	"slices"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// recoveredDatabase answers the takeover's commands from a small account
// table, as a restored database does.
type recoveredDatabase struct {
	t         *testing.T
	hello     bson.D
	users     []recoveredPrincipal
	roles     []recoveredPrincipal
	rootReset bson.D
	changes   []string
	checks    int
	refuseAt  int // custody is lost at this check (0: never)
	failAt    string
	keep      string // a drop the server acknowledges but does not perform
}

func (d *recoveredDatabase) RevalidateRecoveredAccounts(context.Context) error {
	d.checks++
	if d.refuseAt != 0 && d.checks >= d.refuseAt {
		return errors.New("custody lost")
	}
	return nil
}

func (d *recoveredDatabase) command(_ context.Context, database string, c bson.D) (bson.Raw, error) {
	d.t.Helper()
	ok := bson.D{{Key: "ok", Value: 1}}
	verb := c[0].Key
	target, _ := c[0].Value.(string)
	if verb == "find" {
		rows, field := d.users, "user"
		if target == "system.roles" {
			rows, field = d.roles, "role"
		}
		batch := bson.A{}
		for _, r := range rows {
			batch = append(batch, bson.D{{Key: "_id", Value: r.database + "." + r.name}, {Key: field, Value: r.name}, {Key: "db", Value: r.database}})
		}
		return rawBSON(d.t, bson.D{{Key: "cursor", Value: bson.D{{Key: "firstBatch", Value: batch}, {Key: "id", Value: int64(0)}, {Key: "ns", Value: "admin." + target}}}, {Key: "ok", Value: 1}}), nil
	}
	if verb == "hello" {
		return rawBSON(d.t, d.hello), nil
	}
	if verb == "usersInfo" {
		name := c[0].Value.(bson.D)[0].Value.(string)
		row := adminBoundaryUser(name, 7)
		if name == "rootAdmin" && d.rootReset == nil {
			row = replaceUserField(row, "customData", bson.D{{Key: "ctrldbOperation", Value: "op-lost"}})
		}
		return rawBSON(d.t, bson.D{{Key: "users", Value: bson.A{row}}, {Key: "ok", Value: 1}}), nil
	}
	d.changes = append(d.changes, verb+" "+database+"."+target)
	if c[len(c)-1].Key != "writeConcern" {
		d.t.Fatal("account change without majority write concern", verb)
	}
	if d.failAt == verb {
		return nil, errors.New("server refused")
	}
	gone := func(rows []recoveredPrincipal) []recoveredPrincipal {
		return slices.DeleteFunc(slices.Clone(rows), func(r recoveredPrincipal) bool {
			return r.name == target && r.database == database && target != d.keep
		})
	}
	switch verb {
	case "updateUser":
		d.rootReset = c
	case "dropUser":
		d.users = gone(d.users)
	case "dropRole":
		d.roles = gone(d.roles)
	default:
		d.t.Fatal("unexpected command", verb)
	}
	return rawBSON(d.t, ok), nil
}

func restoredAccounts(t *testing.T) (*recoveredDatabase, Identity) {
	_, hello, id, _ := heartbeatFixture()
	return &recoveredDatabase{t: t, hello: hello,
		users: []recoveredPrincipal{{"pbmUser", "admin"}, {"example-a", "admin"}, {"rootAdmin", "admin"}, {"reports", "analytics"}},
		roles: []recoveredPrincipal{{"pbmAnyAction", "admin"}, {"custom", "analytics"}}}, id
}

func TestRecoveredAccountsBecomeThisDeploymentsOwn(t *testing.T) {
	d, id := restoredAccounts(t)
	// A user who signs in with a certificate lives in $external.
	d.users = append(d.users, recoveredPrincipal{"CN=client", "$external"})
	result, err := takeOverRecoveredAccounts(t.Context(), id, "synthetic-root-password", "op-original", d, d.command)
	if err != nil || result.RemovedUsers != 3 || result.RemovedRoles != 1 || result.RootVerified {
		t.Fatal(result, err)
	}
	if !slices.Equal(d.changes, []string{"updateUser admin.rootAdmin", "dropUser admin.example-a", "dropUser analytics.reports", "dropUser $external.CN=client", "dropRole analytics.custom"}) {
		t.Fatal(d.changes)
	}
	// One custody check before each change, and one after the readback.
	if d.checks != len(d.changes)+1 {
		t.Fatal("custody checks", d.checks)
	}
	raw := rawBSON(t, d.rootReset)
	if !textIs(raw.Lookup("pwd"), "synthetic-root-password") || !textIs(raw.Lookup("customData", "ctrldbOperation"), "op-original") || !textIs(raw.Lookup("authenticationRestrictions", "0", "clientSource", "0"), "127.0.0.1/32") || !textIs(raw.Lookup("mechanisms", "0"), "SCRAM-SHA-256") {
		t.Fatal("root account not reset to this deployment's own shape")
	}
}

func TestRecoveredAccountsStopWithoutRetry(t *testing.T) {
	for _, test := range []struct {
		name    string
		change  func(*recoveredDatabase)
		changes int
	}{
		{"not a CtrlDB database", func(d *recoveredDatabase) { d.users = d.users[:2] }, 0},
		{"no backup role", func(d *recoveredDatabase) { d.roles = d.roles[1:] }, 0},
		{"custody lost before the first change", func(d *recoveredDatabase) { d.refuseAt = 1 }, 0},
		{"custody lost between changes", func(d *recoveredDatabase) { d.refuseAt = 3 }, 2},
		{"custody lost after the readback", func(d *recoveredDatabase) { d.refuseAt = 5 }, 4},
		{"password refused", func(d *recoveredDatabase) { d.failAt = "updateUser" }, 1},
		{"drop refused", func(d *recoveredDatabase) { d.failAt = "dropUser" }, 2},
		{"user still present", func(d *recoveredDatabase) { d.keep = "reports" }, 4},
		{"role still present", func(d *recoveredDatabase) { d.keep = "custom" }, 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			d, id := restoredAccounts(t)
			test.change(d)
			if _, err := takeOverRecoveredAccounts(t.Context(), id, "synthetic-root-password", "op-original", d, d.command); !errors.Is(err, errRecoveredAccounts) || len(d.changes) != test.changes {
				t.Fatal(d.changes, err)
			}
		})
	}
}
