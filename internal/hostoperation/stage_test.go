// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func stageFixture(t *testing.T) (*Claim, Materials, time.Time) {
	t.Helper()
	root, r, key, now := fixture(t)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic staging CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(ca)
	r.CASHA256 = hex.EncodeToString(sum[:])
	password, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	pbm, err := host.NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	return acquire(t, root, r, key, now), Materials{CA: ca, RootPassword: password, PBMPassword: pbm}, now
}

func stageAsTestUser(t *testing.T, c *Claim, m Materials, now time.Time) *StagedInputs {
	t.Helper()
	result, err := c.stageInputs(context.Background(), m, now, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(result.Close)
	return result
}

func TestStagingPinsPrivateFilesAndSurvivesClosure(t *testing.T) {
	c, m, now := stageFixture(t)
	staged := stageAsTestUser(t, c, m, now)
	if err := staged.Verify(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if len(staged.files) != 6 {
		t.Fatalf("unexpected staged files: %d", len(staged.files))
	}
	for _, file := range staged.files {
		info, err := c.root.Lstat(file.name)
		if err != nil || info.Mode().Perm() != 0400 {
			t.Fatal("unsafe file permissions")
		}
	}
	for _, suffix := range []string{"intent", "result"} {
		data, err := c.root.ReadFile("operation-" + c.record.Request.OperationID + ".inputs." + suffix + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, m.RootPassword.CopyBytes()) || bytes.Contains(data, m.PBMPassword.CopyBytes()) {
			t.Fatal("secret in durable record")
		}
		if !strings.Contains(string(data), c.Digest()) {
			t.Fatal("missing claim binding")
		}
	}
	if _, err := c.stageInputs(context.Background(), m, now, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("staging replayed")
	}
	copied := *staged
	copied.Close()
	if err := staged.Verify(context.Background(), now); err == nil {
		t.Fatal("closed descriptor accepted")
	}
	for _, file := range staged.files {
		if _, err := c.root.Lstat(file.name); err != nil {
			t.Fatal("close erased evidence")
		}
	}
}

func TestStagingInputRefusalsDoNotCreateIntent(t *testing.T) {
	for _, reason := range []string{"CA mismatch", "missing credential", "cancelled", "expired", "fractional expiry"} {
		t.Run(reason, func(t *testing.T) {
			c, m, now := stageFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch reason {
			case "CA mismatch":
				m.CA = append(m.CA, 'x')
			case "missing credential":
				m.RootPassword = host.Secret{}
			case "cancelled":
				cancel()
			case "expired":
				now = c.record.Request.ExpiresAt
			case "fractional expiry":
				r := c.record.Request
				r.ExpiresAt = r.ExpiresAt.Add(time.Nanosecond)
				if validRequest(r, now) {
					t.Fatal("fractional expiry accepted")
				}
				return
			}
			if _, err := c.stageInputs(ctx, m, now, os.Getuid(), os.Getgid()); err == nil {
				t.Fatal("invalid staging accepted")
			}
			if _, err := c.root.Lstat("operation-" + c.record.Request.OperationID + ".inputs.intent.json"); !os.IsNotExist(err) {
				t.Fatal("input refusal created intent")
			}
			if _, err := c.root.Lstat("operations"); !os.IsNotExist(err) {
				t.Fatal("input refusal created directory")
			}
		})
	}
}

func TestStagingDoesNotAdoptExistingOperationDirectory(t *testing.T) {
	c, m, now := stageFixture(t)
	if err := c.root.Mkdir("operations", 0700); err != nil {
		t.Fatal(err)
	}
	directory := path.Join("operations", c.record.Request.OperationID)
	if err := c.root.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.root.WriteFile(path.Join(directory, "sentinel"), []byte("pre-existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.stageInputs(context.Background(), m, now, os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("existing directory adopted")
	}
	data, err := c.root.ReadFile(path.Join(directory, "sentinel"))
	if err != nil || string(data) != "pre-existing" {
		t.Fatal("existing file changed")
	}
	if _, err := c.root.Lstat("operation-" + c.record.Request.OperationID + ".inputs.intent.json"); err != nil {
		t.Fatal("failure lost durable intent")
	}
}

func TestStagedInputsRejectFileAndDirectoryDrift(t *testing.T) {
	for _, change := range []string{"mode", "content", "replacement", "symlink", "directory", "expired", "claim"} {
		t.Run(change, func(t *testing.T) {
			c, m, now := stageFixture(t)
			staged := stageAsTestUser(t, c, m, now)
			name := path.Join("operations", c.record.Request.OperationID, "secrets/root-password")
			switch change {
			case "mode":
				if err := c.root.Chmod(name, 0600); err != nil {
					t.Fatal(err)
				}
			case "content":
				if err := c.root.Chmod(name, 0600); err != nil {
					t.Fatal(err)
				}
				if err := c.root.WriteFile(name, bytes.Repeat([]byte("z"), 43), 0400); err != nil {
					t.Fatal(err)
				}
				if err := c.root.Chmod(name, 0400); err != nil {
					t.Fatal(err)
				}
			case "replacement":
				data, err := c.root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.root.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := c.root.WriteFile(name, data, 0400); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := c.root.Remove(name); err != nil {
					t.Fatal(err)
				}
				if err := c.root.Symlink("pbm-password", name); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := c.root.Chmod(path.Dir(name), 0755); err != nil {
					t.Fatal(err)
				}
			case "expired":
				now = c.record.Request.ExpiresAt
			case "claim":
				if err := c.root.WriteFile(claimName, []byte("tampered"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := staged.Verify(context.Background(), now); err == nil {
				t.Fatal("drift accepted")
			}
		})
	}
}

func TestProductionStagerRequiresSupportedRootHost(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("production ownership is exercised by live host acceptance")
	}
	c, m, now := stageFixture(t)
	if _, err := c.StageInputs(context.Background(), m, now); err == nil {
		t.Fatal("unsupported host admitted")
	}
	if _, err := c.root.Lstat("operations"); !os.IsNotExist(err) {
		t.Fatal("unsupported host wrote inputs")
	}
}

func TestStagedInputsRejectOwnershipDrift(t *testing.T) {
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	otherGID := -1
	for _, gid := range groups {
		if gid != os.Getegid() {
			otherGID = gid
			break
		}
	}
	if os.Geteuid() == 0 {
		otherGID = os.Getegid() + 1
	}
	for _, target := range []string{"secret", "directory"} {
		for _, change := range []string{"uid", "gid"} {
			t.Run(target+"/"+change, func(t *testing.T) {
				if change == "uid" && os.Geteuid() != 0 {
					t.Skip("UID reassignment requires root")
				}
				if change == "gid" && otherGID < 0 {
					t.Skip("requires an alternate permitted group")
				}
				c, m, now := stageFixture(t)
				staged := stageAsTestUser(t, c, m, now)
				if err := staged.Verify(context.Background(), now); err != nil {
					t.Fatal(err)
				}
				name := path.Join("operations", c.record.Request.OperationID, "secrets")
				if target == "secret" {
					name = path.Join(name, "root-password")
				}
				before, err := c.root.Lstat(name)
				if err != nil {
					t.Fatal(err)
				}
				uid, gid := os.Geteuid(), otherGID
				if change == "uid" {
					uid, gid = os.Geteuid()+1, os.Getegid()
				}
				if err := c.root.Chown(name, uid, gid); err != nil {
					t.Fatal(err)
				}
				after, err := c.root.Lstat(name)
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size() {
					t.Fatal("test changed properties other than ownership")
				}
				if err := staged.Verify(context.Background(), now); err == nil {
					t.Fatal("staged input ownership drift accepted")
				}
			})
		}
	}
}
