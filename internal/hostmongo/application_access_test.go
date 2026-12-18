// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func TestApplicationUserAdmitsOnlyScopedRoles(t *testing.T) {
	good := ApplicationUser{Name: "application-a", Role: "readWrite", Databases: []string{"application"}, OperationID: "op-1"}
	if !good.valid() {
		t.Fatal("scoped user refused")
	}
	for name, edit := range map[string]func(*ApplicationUser){
		"root role":    func(u *ApplicationUser) { u.Role = "root" },
		"admin db":     func(u *ApplicationUser) { u.Databases = []string{"admin"} },
		"local db":     func(u *ApplicationUser) { u.Databases = []string{"local"} },
		"no slot":      func(u *ApplicationUser) { u.Name = "application" },
		"other user":   func(u *ApplicationUser) { u.Name = "rootAdmin" },
		"no database":  func(u *ApplicationUser) { u.Databases = nil },
		"no operation": func(u *ApplicationUser) { u.OperationID = "" },
	} {
		u := good
		u.Databases = append([]string(nil), good.Databases...)
		edit(&u)
		if u.valid() {
			t.Fatal("unsafe user admitted", name)
		}
	}
}

func TestCredentialEndpointsArePrivateOrLoopbackOnly(t *testing.T) {
	authority, err := host.NewAuthority(time.Now().UTC(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca := authority.CertificatePEM()
	password, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{ReplicaSet: "rs0", MemberDNS: "db-1.internal.example.invalid"}
	for _, address := range []string{"127.0.0.1", "10.20.0.2"} {
		opts, err := credentialOptions(id, ca, "application-a", password, address, "probe", time.Now().UTC())
		if err != nil || opts.TLSConfig.ServerName != address || opts.Dialer.(fixedDialer).endpoint != address+":27017" || *opts.RetryWrites || *opts.RetryReads {
			t.Fatal("endpoint not pinned", address, err)
		}
	}
	for _, address := range []string{"34.1.2.3", "localhost", "::1", "10.20.0.2:1", ""} {
		if _, err := credentialOptions(id, ca, "application-a", password, address, "probe", time.Now().UTC()); err == nil {
			t.Fatal("public or ambiguous endpoint admitted", address)
		}
	}
	user := ApplicationUser{Name: "application-a", Role: "readWrite", Databases: []string{"application"}, OperationID: "op-1"}
	if _, err := ProveApplicationAccess(context.Background(), id, ca, "127.0.0.1", user, password); err == nil {
		t.Fatal("loopback proof cannot show private reachability")
	}
}

func TestOnlyAuthenticationFailedCountsAsRefusal(t *testing.T) {
	if !isAuthenticationFailure(mongo.CommandError{Code: 18}) {
		t.Fatal("AuthenticationFailed not recognized")
	}
	for _, err := range []error{
		mongo.CommandError{Code: 13},
		errors.New("connection refused"),
		context.DeadlineExceeded,
		driver.Error{Code: 18},
		nil,
	} {
		if err != nil && isAuthenticationFailure(err) {
			t.Fatal("non-authentication failure counted as refusal", err)
		}
	}
}
