// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostmongo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// TestNativeRecoveredAccounts takes over the accounts of a real MongoDB that
// holds another environment's users, as after PBM's restore. It runs only on a
// disposable VM that prepared the server (CTRLDB_NATIVE_RECOVERY=certs, then
// run, in CTRLDB_NATIVE_RECOVERY_DIR).
func TestNativeRecoveredAccounts(t *testing.T) {
	phase, dir := os.Getenv("CTRLDB_NATIVE_RECOVERY"), os.Getenv("CTRLDB_NATIVE_RECOVERY_DIR")
	if phase == "" || dir == "" {
		t.Skip("needs a prepared disposable MongoDB")
	}
	id := Identity{ReplicaSet: "rs0", MemberDNS: "db.example.internal"}
	if phase == "certs" {
		writeNativeRecoveryCertificates(t, dir, id.MemberDNS)
		return
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	password := func(c string) host.Secret {
		secret, err := host.DatabasePasswordFromBytes([]byte(strings.Repeat(c, 43)))
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	pbm, lost, root := password("p"), password("L"), password("N")
	authority := nativeRecoveryAuthority{}
	if _, err := TakeOverRecoveredAccounts(t.Context(), id, ca, lost, root, "op-new", authority); err == nil {
		t.Fatal("took over with a wrong backup password")
	}
	result, err := TakeOverRecoveredAccounts(t.Context(), id, ca, pbm, root, "op-new", authority)
	if err != nil || !result.RootVerified || result.RemovedUsers != 3 || result.RemovedRoles != 1 {
		t.Fatal(result, err)
	}
	t.Logf("removed %d users and %d roles", result.RemovedUsers, result.RemovedRoles)
	for name, credential := range map[string]struct {
		user   string
		secret host.Secret
		want   bool
	}{
		"new administrator":       {"rootAdmin", root, true},
		"lost administrator":      {"rootAdmin", lost, false},
		"lost application user":   {"application-a", lost, false},
		"backup user still works": {"pbmUser", pbm, true},
	} {
		opts, err := credentialOptions(id, ca, credential.user, credential.secret, loopbackAddress, "ctrldb-native", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		client, closeClient, err := connect(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pbmCommand(t.Context(), client.Database("admin"), bson.D{{Key: "usersInfo", Value: 1}})
		_ = closeClient()
		if (err == nil) != credential.want {
			t.Fatal(name, err)
		}
	}
	// The deployment's next steps find exactly this deployment's accounts.
	user := ApplicationUser{Name: "application-a", Role: "readWrite", Databases: []string{"application"}, OperationID: "op-new"}
	if state, err := CreateApplicationUser(t.Context(), id, ca, root, user, password("A")); err != nil || state.State != "active" {
		t.Fatal("a fresh application user after the takeover", ApplicationAccessStage(err), err)
	}
}

type nativeRecoveryAuthority struct{}

func (nativeRecoveryAuthority) RevalidateRecoveredAccounts(ctx context.Context) error {
	return ctx.Err()
}

func writeNativeRecoveryCertificates(t *testing.T, dir, member string) {
	t.Helper()
	now := time.Now().UTC()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	authorityKey, serverKey := key(), key()
	authority := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "native recovery CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	authorityRaw, err := x509.CreateCertificate(rand.Reader, authority, authority, &authorityKey.PublicKey, authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	server := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: member}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, DNSNames: []string{member}, IPAddresses: []net.IP{net.ParseIP(loopbackAddress)}}
	serverRaw, err := x509.CreateCertificate(rand.Reader, server, authority, &serverKey.PublicKey, authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"ca.pem":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authorityRaw}),
		"server.pem": append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverRaw})...),
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
