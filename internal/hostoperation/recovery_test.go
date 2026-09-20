// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func recoveryFixture(t *testing.T) (*Claim, InitializationInputs) {
	t.Helper()
	root, request, key, now := fixture(t)
	ca, err := host.NewAuthority(now, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	password, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	pbm, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	replica, err := host.NewReplicaKey()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(ca.CertificatePEM())
	request.CASHA256 = hex.EncodeToString(digest[:])
	c := acquire(t, root, request, key, now)
	// Exercise actual filesystem custody as the local user. This does not prove
	// native admission; Initialize enforces the independently verified kernel.
	c.initializationAttempted = true
	return c, InitializationInputs{Jobs: Materials{CA: ca.CertificatePEM(), RootPassword: password, PBMPassword: pbm}, Mongo: MongoMaterials{CA: ca.CertificatePEM(), ReplicaKey: replica}, AuthorityKey: ca.EscrowKey()}
}

func TestRecoveryMaterialRetainsAllSecretsWithPrivateCustody(t *testing.T) {
	c, input := recoveryFixture(t)
	staged, err := c.stageRecovery(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	defer staged.Close()
	if err := staged.Verify(context.Background(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	expected := map[string][]byte{"ca.pem": input.Jobs.CA, "ca.key": input.AuthorityKey.CopyBytes(), "root-password": input.Jobs.RootPassword.CopyBytes(), "pbm-password": input.Jobs.PBMPassword.CopyBytes(), "mongod-keyfile": input.Mongo.ReplicaKey.CopyBytes()}
	defer clearRecoveryMaterial(expected)
	for name, want := range expected {
		got, err := c.root.ReadFile("recovery/" + name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("recovery value not retained", name)
		}
		clear(got)
	}
	for _, file := range staged.files {
		if file.uid != uint32(os.Geteuid()) || file.gid != uint32(os.Getegid()) || file.identity.Mode().Perm() != 0400 {
			t.Fatal("recovery file assigned to container or insecure mode")
		}
	}
	for _, name := range []string{"host.recovery.intent.json", "host.recovery.result.json"} {
		record, err := c.root.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for secret, value := range expected {
			if secret != "ca.pem" && bytes.Contains(record, value) {
				t.Fatal("secret in recovery record")
			}
		}
		if !bytes.Contains(record, []byte(`"escrowVerified":false`)) || !bytes.Contains(record, []byte(c.Digest())) {
			t.Fatal("misleading recovery receipt")
		}
	}
	if got, err := c.stageRecovery(context.Background(), input); err == nil || got != nil {
		t.Fatal("recovery creation replayed")
	}
	staged.Close()
	for name := range expected {
		if _, err := c.root.Lstat("recovery/" + name); err != nil {
			t.Fatal("close or retry erased recovery source")
		}
	}
	if _, err := c.root.Lstat(claimName); err != nil {
		t.Fatal("claim removed")
	}
}

func TestRecoveryRefusalDoesNotCreateIntentOrSecrets(t *testing.T) {
	for _, fault := range []string{"not admitted", "canceled", "missing key", "wrong key", "missing password", "missing replica", "different CA", "tampered claim"} {
		t.Run(fault, func(t *testing.T) {
			c, input := recoveryFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "not admitted":
				c.initializationAttempted = false
			case "canceled":
				cancel()
			case "missing key":
				input.AuthorityKey = host.Secret{}
			case "wrong key":
				other, err := host.NewAuthority(time.Now().UTC(), 48*time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				input.AuthorityKey = other.EscrowKey()
			case "missing password":
				input.Jobs.RootPassword = host.Secret{}
			case "missing replica":
				input.Mongo.ReplicaKey = host.Secret{}
			case "different CA":
				input.Mongo.CA = append(input.Mongo.CA, 'x')
			case "tampered claim":
				if err := c.root.WriteFile(claimName, []byte("tampered"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := c.stageRecovery(ctx, input); err == nil || got != nil {
				t.Fatal("invalid recovery staging accepted")
			}
			for _, name := range []string{"host.recovery.intent.json", "recovery"} {
				if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("refused staging mutated host", name)
				}
			}
		})
	}
}

func TestRecoveryInterruptedDirectoryIsNeverAdopted(t *testing.T) {
	c, input := recoveryFixture(t)
	if err := c.root.Mkdir("recovery", 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.root.WriteFile("recovery/ca.key", []byte("existing secret sentinel"), 0400); err != nil {
		t.Fatal(err)
	}
	if got, err := c.stageRecovery(context.Background(), input); err == nil || got != nil {
		t.Fatal("existing recovery directory adopted")
	}
	data, err := c.root.ReadFile("recovery/ca.key")
	if err != nil || string(data) != "existing secret sentinel" {
		t.Fatal("existing recovery key changed")
	}
	if _, err := c.root.Lstat("host.recovery.intent.json"); err != nil {
		t.Fatal("failed attempt lost intent")
	}
	if _, err := c.root.Lstat("host.recovery.result.json"); !os.IsNotExist(err) {
		t.Fatal("failed attempt reported success")
	}
}

func TestRecoveryCustodyRejectsDrift(t *testing.T) {
	for _, fault := range []string{"permissions", "replacement", "symlink", "directory", "closed"} {
		t.Run(fault, func(t *testing.T) {
			c, input := recoveryFixture(t)
			staged, err := c.stageRecovery(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			defer staged.Close()
			switch fault {
			case "permissions":
				err = c.root.Chmod("recovery/ca.key", 0644)
			case "replacement", "symlink":
				if err = c.root.Rename("recovery/ca.key", "recovery/original.key"); err != nil {
					t.Fatal(err)
				}
				if fault == "symlink" {
					err = c.root.Symlink("original.key", "recovery/ca.key")
				} else {
					err = c.root.WriteFile("recovery/ca.key", input.AuthorityKey.CopyBytes(), 0400)
				}
			case "directory":
				err = c.root.Chmod("recovery", 0755)
			case "closed":
				staged.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if staged.Verify(context.Background(), time.Now().UTC()) == nil {
				t.Fatal("recovery custody drift accepted")
			}
		})
	}
}
