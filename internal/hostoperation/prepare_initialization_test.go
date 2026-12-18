// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func preparationFixture(t *testing.T) (*PreparedInitialization, time.Time) {
	t.Helper()
	_, request, _, now := fixture(t)
	layout, err := hostlayout.New("/opt/ctrldb", "/srv/ctrldb")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	request.CASHA256 = ""
	request.EngineSHA256 = engine.SHA256()
	p, err := PrepareInitialization(context.Background(), request, engine, netip.MustParseAddr("10.42.0.5"), "/opt/ctrldb-runtime", now, 365*24*time.Hour, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, now
}
func TestPreparedInitializationExposesOnlyBoundPublicMaterial(t *testing.T) {
	p, _ := preparationFixture(t)
	request, err := p.Request()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := p.CertificatePEM()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(ca)
	if request.CASHA256 != hex.EncodeToString(digest[:]) || bytes.Contains(ca, []byte("PRIVATE")) {
		t.Fatal("public CA binding differs")
	}
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatal("CA response is not a single public certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		t.Fatal("invalid prepared CA", err)
	}
	request.Scripts[0] = "changed"
	ca[0] = '!'
	again, _ := p.Request()
	againCA, _ := p.CertificatePEM()
	if again.Scripts[0] == "changed" || againCA[0] == '!' {
		t.Fatal("public copies alias private preparation")
	}
	if initialized, err := p.Initialize(context.Background()); err == nil || initialized != nil {
		t.Fatal("preparation authorized initialization without admission")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CertificatePEM(); err == nil {
		t.Fatal("closed preparation readable")
	}
	if _, err := p.Request(); err == nil {
		t.Fatal("closed preparation reusable")
	}
}
func TestPreparedInitializationBindsAdmissionAndConsumesAcquisition(t *testing.T) {
	p, now := preparationFixture(t)
	request, _ := p.Request()
	pub, key, a := admissionFixture(t, request, now)
	for _, fault := range []string{"CA", "plan", "instance"} {
		edited := a
		switch fault {
		case "CA":
			edited.Request.CASHA256 = strings.Repeat("a", 64)
		case "plan":
			edited.Request.PlanSHA256 = strings.Repeat("e", 64)
		case "instance":
			edited.Request.InstanceID = "98765"
		}
		verified := signAdmission(t, pub, key, edited, now)
		if claim, err := p.Acquire(context.Background(), nil, verified, nil, now); err == nil || claim != nil || p.acquisitionAttempted {
			t.Fatal("different signed request consumed preparation", fault)
		}
	}
	verified := signAdmission(t, pub, key, a, now)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if claim, err := p.Acquire(ctx, nil, verified, nil, now); err == nil || claim != nil || !p.acquisitionAttempted {
		t.Fatal("interrupted acquisition not terminal")
	}
	if claim, err := p.Acquire(context.Background(), nil, verified, nil, now); err == nil || claim != nil {
		t.Fatal("acquisition replay admitted")
	}
}
func TestPrepareInitializationRejectsIncompleteInputs(t *testing.T) {
	_, r, _, now := fixture(t)
	layout, _ := hostlayout.New("/opt/ctrldb", "/srv/ctrldb")
	engine, _ := host.RenderEngine(layout)
	r.EngineSHA256 = engine.SHA256()
	r.CASHA256 = ""
	for _, fault := range []string{"CA supplied", "engine mismatch", "public IP", "relative runtime", "missing script", "expired", "canceled"} {
		candidate := r
		candidate.Scripts = append([]string(nil), r.Scripts...)
		address := netip.MustParseAddr("10.42.0.5")
		runtimeDirectory := "/opt/ctrldb-runtime"
		ctx, cancel := context.WithCancel(context.Background())
		switch fault {
		case "CA supplied":
			candidate.CASHA256 = strings.Repeat("a", 64)
		case "engine mismatch":
			candidate.EngineSHA256 = strings.Repeat("a", 64)
		case "public IP":
			address = netip.MustParseAddr("203.0.113.5")
		case "relative runtime":
			runtimeDirectory = "relative"
		case "missing script":
			candidate.Scripts = candidate.Scripts[:1]
		case "expired":
			candidate.ExpiresAt = now
		case "canceled":
			cancel()
		}
		prepared, err := PrepareInitialization(ctx, candidate, engine, address, runtimeDirectory, now, 365*24*time.Hour, 30*24*time.Hour)
		cancel()
		if err == nil || prepared != nil {
			t.Fatal("invalid preparation accepted", fault)
		}
	}
}
