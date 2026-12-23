// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func TestBootTLSValidatesCurrentSignedMaterial(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority, err := host.NewAuthority(now, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server, err := authority.IssueServer("mongo.example.internal", netip.MustParseAddr("10.20.0.2"), now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := host.NewReplicaKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "expired", "not yet valid", "wrong DNS", "wrong IP", "invalid replica", "unsigned replacement", "writable key", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			root, config := bootFilesFixture(t)
			files := map[string][]byte{"secrets/mongod-keyfile": replica.CopyBytes(), "tls/mongod/ca.pem": authority.CertificatePEM(), "tls/mongod/mongod.pem": server.CopyBytes(), "tls/pbm/ca.pem": authority.CertificatePEM()}
			defer func() {
				for _, data := range files {
					clear(data)
				}
			}()
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "expired":
				at = now.Add(24 * time.Hour)
			case "not yet valid":
				at = now.Add(-time.Hour)
			case "wrong DNS":
				config.MemberDNS = "other.example.internal"
			case "wrong IP":
				config.PrivateAddress = "10.20.0.3"
				layout, err := hostlayout.New(config.StackDirectory, config.DataMount)
				if err != nil {
					t.Fatal(err)
				}
				stack, err := host.RenderStack(netip.MustParseAddr(config.PrivateAddress), config.ReplicaSet, layout)
				if err != nil {
					t.Fatal(err)
				}
				digest := sha256.Sum256(stack.MongodJSON())
				config.Files[0].SHA256 = hex.EncodeToString(digest[:])
			case "invalid replica":
				files["secrets/mongod-keyfile"] = []byte("not a replica key")
			case "canceled":
				cancel()
			}
			for i, file := range config.Files {
				data, exists := files[file.Path]
				if !exists {
					continue
				}
				if err := root.Chmod(file.Path, 0600); err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile(file.Path, data, 0400); err != nil {
					t.Fatal(err)
				}
				if err := root.Chmod(file.Path, 0400); err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(data)
				if fault != "unsigned replacement" || file.Path != "tls/mongod/mongod.pem" {
					config.Files[i].SHA256 = hex.EncodeToString(sum[:])
				}
			}
			if fault == "writable key" {
				if err := root.Chmod("tls/mongod/mongod.pem", 0600); err != nil {
					t.Fatal(err)
				}
			}
			fingerprint, expires, err := inspectBootTLS(ctx, root, config, at)
			if fault == "none" {
				if err != nil || len(fingerprint) != 64 || !expires.Equal(now.Add(24*time.Hour)) {
					t.Fatal("valid material rejected or wrong expiry", err)
				}
			} else if err != errBootAuthorization || fingerprint != "" || !expires.IsZero() {
				t.Fatal("invalid material acquired observation", fault)
			}
			if fault == "writable key" {
				info, err := root.Lstat("tls/mongod/mongod.pem")
				if err != nil || info.Mode() != 0600 {
					t.Fatal("checker repaired key permissions")
				}
			}
		})
	}
}

func TestBootHostInspectionIsReusedOnlyInsideItsOwnValidity(t *testing.T) {
	at := time.Now().UTC()
	o := BootHostObservation{ObservedAt: at, ValidUntil: at.Add(30 * time.Second)}
	for offset, want := range map[time.Duration]bool{
		-time.Nanosecond: false, 0: true, 24 * time.Second: true,
		30*time.Second - bootHostReuseMargin: false, 30 * time.Second: false,
	} {
		if o.reusable(at.Add(offset)) != want {
			t.Fatal("wrong reuse decision", offset)
		}
	}
	if (BootHostObservation{}).reusable(at) {
		t.Fatal("missing inspection reused")
	}
	// Reuse never replaces retained custody.
	for _, c := range []*bootHostCustody{nil, {observation: o}, {observation: o, closed: true}, {observation: o, failed: true}} {
		if c.recheck(context.Background()) == nil {
			t.Fatal("inspection reused without retained custody")
		}
	}
}

func TestBootHostRefusesMissingInputsAndUnsupportedRuntime(t *testing.T) {
	grant, pub, key, now := bootAuthorizationFixture(t)
	raw, sig := signBootFixture(t, grant, key)
	proof, err := VerifyBootAuthorization(pub, raw, sig, now)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := bootFilesFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, candidate := range []*SignedBootAuthorization{nil, {}, proof} {
		observed, err := candidate.InspectHost(ctx, root, pub, "0.1.1")
		if err != errBootAuthorization || observed.Schema != "" {
			t.Fatal("canceled host check acquired observation")
		}
		observed, err = candidate.InspectHost(context.Background(), nil, pub, "0.1.1")
		if err != errBootAuthorization || observed.Schema != "" {
			t.Fatal("missing root acquired observation")
		}
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		observed, err := proof.InspectHost(context.Background(), root, pub, "0.1.1")
		if err != errBootAuthorization || observed.Schema != "" {
			t.Fatal("unsupported host acquired observation")
		}
	}
}
