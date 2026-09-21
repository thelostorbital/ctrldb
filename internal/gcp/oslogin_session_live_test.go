// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"golang.org/x/crypto/ssh"
)

// Explicitly opted-in adapter verification, not production admission or CLI
// acceptance. The operator must supply original session creation receipts,
// reviewed first-boot provenance and current exact-resource permissions before
// running this on an unused, disposable VM. It never imports persistent keys.
// One signing intent is durably written; an ambiguous attempt is not retried.
func TestLiveOSLoginCertificateIAP(t *testing.T) {
	runLiveOSLoginCertificateIAP(t, false)
}

func runLiveOSLoginCertificateIAP(t *testing.T, install bool) {
	flag := "CTRLDB_LIVE_CERTIFICATE_IAP"
	if install {
		flag = "CTRLDB_LIVE_BOOTSTRAP_IAP"
	}
	if os.Getenv(flag) != "owned-disposable" {
		t.Skip("disposable certificate/IAP test not requested")
	}
	// Validate and retain the exact signed artifact bytes before any provider
	// access, particularly certificate issuance. Dispatch validates them again.
	var artifacts liveBootstrapArtifacts
	if install {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		artifacts = prepareLiveBootstrapInstall(t, ctx)
	}
	raw, err := os.ReadFile(os.Getenv("CTRLDB_LIVE_CERTIFICATE_TARGET"))
	if err != nil {
		t.Fatal("target unavailable")
	}
	var target struct {
		Account, Project, Region, Zone, InstanceID, Name, Nonce, ServiceAccount string
		CreatedAt                                                               time.Time
	}
	if decodeVersionJSON(raw, &target) != nil {
		t.Fatal("invalid target")
	}
	evidence := os.Getenv("CTRLDB_LIVE_CERTIFICATE_EVIDENCE")
	sdk := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	home, err := os.UserHomeDir()
	if err != nil || evidence == "" || sdk == "" {
		t.Fatal("explicit test paths required")
	}
	if err := os.Mkdir(evidence, 0700); err != nil {
		t.Fatal("fresh evidence directory required; never repeat an ambiguous attempt")
	}
	syncDirectory := func(path string) {
		t.Helper()
		f, e := os.Open(path)
		if e != nil {
			t.Fatal("evidence directory unavailable")
		}
		se := f.Sync()
		ce := f.Close()
		if se != nil || ce != nil {
			t.Fatal("evidence directory durability")
		}
	}
	syncDirectory(filepath.Dir(evidence))
	write := func(name string, value any) {
		t.Helper()
		data, e := json.Marshal(value)
		if e != nil {
			t.Fatal("evidence encoding")
		}
		f, e := os.OpenFile(filepath.Join(evidence, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal("evidence already exists or unavailable")
		}
		n, we := f.Write(data)
		se := f.Sync()
		ce := f.Close()
		if we != nil || n != len(data) || se != nil || ce != nil {
			t.Fatal("evidence durability")
		}
		syncDirectory(evidence)
	}
	config := os.Getenv("CLOUDSDK_CONFIG")
	if config == "" {
		config = filepath.Join(home, ".config", "gcloud")
	}
	c, err := NewReadClient(ReadClientOptions{GcloudPath: sdk, SearchPath: filepath.Dir(sdk) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: config, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal("reader initialization failed")
	}
	timeout := 3 * time.Minute
	if install {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	runtime, err := discoverSDKRuntime(ctx, c.boundary, runner.Request{Executable: c.executable, Environment: c.environment, Timeout: 30 * time.Second, StdoutLimitBytes: 8192, StderrLimitBytes: 1024})
	if err != nil {
		t.Fatal("SDK runtime unavailable")
	}
	profile, err := c.ObserveOSLoginProfile(ctx, target.Account, target.Project)
	if err != nil {
		t.Fatal("OS Login identity unavailable", err)
	}
	pinTarget := BootstrapHostKeyTarget{Account: target.Account, Project: target.Project, Zone: target.Zone, InstanceID: target.InstanceID, Name: target.Name, Nonce: target.Nonce, CreatedAt: target.CreatedAt}
	pin, err := c.ObserveBootstrapHostKey(ctx, pinTarget)
	if err != nil {
		t.Fatal("original VM bootstrap key unavailable", err)
	}
	host, err := pin.PublicKey()
	if err != nil {
		t.Fatal("host key unavailable")
	}
	key, err := hosttransport.NewLoginKey()
	if err != nil {
		t.Fatal("ephemeral key generation")
	}
	request := osloginCertificateTarget{Account: target.Account, Project: target.Project, Region: target.Region, Zone: target.Zone, InstanceID: target.InstanceID, ServiceAccount: target.ServiceAccount, PublicKey: string(key.PublicKey())}
	now := time.Now().UTC()
	if !request.valid() || !profile.FreshFor(target.Account, target.Project, now) || !pin.FreshFor(pinTarget, now) {
		t.Fatal("stale or invalid login scope")
	}
	digest := sha256.Sum256(key.PublicKey())
	write("sign-intent.json", struct {
		Target          osloginCertificateTarget
		PublicKeySHA256 string
		At              time.Time
	}{request, hex.EncodeToString(digest[:]), now})
	certificate, err := c.boundary.signOSLoginCertificate(ctx, runtime, request)
	if err != nil {
		write("sign-ambiguous.json", map[string]any{"at": time.Now().UTC(), "mayHaveIssued": true, "automaticRetry": false})
		t.Fatal("certificate request failed; inspect provider outcome before another attempt")
	}
	public, _, _, _, err := ssh.ParseAuthorizedKey(certificate)
	if err != nil {
		t.Fatal("certificate decoding")
	}
	cert, ok := public.(*ssh.Certificate)
	if !ok {
		t.Fatal("certificate expected")
	}
	write("certificate-shape.json", map[string]any{"at": time.Now().UTC(), "serial": cert.Serial, "validAfter": cert.ValidAfter, "validBefore": cert.ValidBefore, "principalCount": len(cert.ValidPrincipals), "expectedPrincipalPresent": len(cert.ValidPrincipals) == 1 && cert.ValidPrincipals[0] == profile.Username(), "criticalOptionCount": len(cert.CriticalOptions), "extensionCount": len(cert.Extensions)})
	signer, err := key.CertificateSigner(certificate, profile.Username(), time.Now().UTC())
	if err != nil {
		t.Fatal("provider certificate violates client profile; no SSH dispatched")
	}
	// Re-read the original VM/public boot record after issuance before routing by
	// name through IAP. The exact host key prevents name reuse from authenticating
	// a replacement server. Provider observation is still not an atomic fence.
	current, err := c.ObserveBootstrapHostKey(ctx, pinTarget)
	if err != nil {
		t.Fatal("original VM changed after signing")
	}
	currentKey, err := current.PublicKey()
	if err != nil || !bytes.Equal(host.Marshal(), currentKey.Marshal()) {
		t.Fatal("host key changed")
	}
	streamLifetime := time.Minute
	if install {
		streamLifetime = 2 * time.Minute
	}
	stream, err := c.boundary.startIAP(ctx, iapTarget{target.Account, target.Project, target.Zone, target.Name}, time.Now().UTC().Add(streamLifetime))
	if err != nil {
		t.Fatal("IAP stream unavailable")
	}
	defer func() { _ = stream.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()
	if install {
		connect := func() (net.Conn, error) {
			current, err := c.ObserveBootstrapHostKey(ctx, pinTarget)
			if err != nil {
				return nil, err
			}
			key, err := current.PublicKey()
			if err != nil || !bytes.Equal(key.Marshal(), host.Marshal()) {
				return nil, errors.New("original host changed")
			}
			return c.boundary.startIAP(ctx, iapTarget{target.Account, target.Project, target.Zone, target.Name}, time.Now().UTC().Add(2*time.Minute))
		}
		// Installation, replay refusal, and both independent observations share
		// the existing five-minute test bound. A separate two-minute request
		// expiry can elapse during repeated provider identity reads even when
		// installation succeeds, preventing the final read-only observation.
		installDeadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("bounded installer context required")
		}
		runLiveBootstrapInstall(t, ctx, stream, connect, hosttransport.BootstrapRequest{
			SSH:         hosttransport.Request{User: profile.Username(), Stack: "/opt/ctrldb-installer-test", HostKey: host, Signer: signer, ExpiresAt: installDeadline.UTC().Truncate(time.Second)},
			OperationID: os.Getenv("CTRLDB_LIVE_BOOTSTRAP_OPERATION"), Project: target.Project, Zone: target.Zone, InstanceID: target.InstanceID,
		}, artifacts, write)
		return
	}
	if stream.SetDeadline(time.Now().Add(20*time.Second)) != nil {
		t.Fatal("IAP deadline")
	}
	hostKeyObserved, hostKeyMatched := false, false
	cfg := &ssh.ClientConfig{HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, User: profile.Username(), Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: func(_ string, _ net.Addr, actual ssh.PublicKey) error {
		hostKeyObserved = true
		hostKeyMatched = bytes.Equal(actual.Marshal(), host.Marshal())
		if !hostKeyMatched {
			return errors.New("host key mismatch")
		}
		return nil
	}}
	conn, channels, requests, err := ssh.NewClientConn(stream, "disposable-iap-host", cfg)
	if err != nil {
		write("handshake-failure.json", map[string]any{"at": time.Now().UTC(), "hostKeyObserved": hostKeyObserved, "hostKeyMatched": hostKeyMatched, "automaticRetry": false})
		t.Fatal("certificate-authenticated pinned SSH handshake failed")
	}
	client := ssh.NewClient(conn, channels, requests)
	defer func() { _ = client.Close() }()
	remote, err := client.NewSession()
	if err != nil {
		t.Fatal("SSH session refused")
	}
	defer func() { _ = remote.Close() }()
	// SSH drains stdout and stderr concurrently; keep their buffers separate.
	var output, diagnostics limitedLiveOutput
	remote.Stdout = &output
	remote.Stderr = &diagnostics
	// Fixed read-only command, no installer or inert replacement agent. This
	// proves OS Admin Login only; it does not claim agent/controller acceptance.
	if remote.Run("/usr/bin/sudo -n -- /usr/bin/id -u") != nil || strings.TrimSpace(output.String()) != "0" {
		t.Fatal("OS Admin Login root identity not verified")
	}
	write("result.json", map[string]any{"at": time.Now().UTC(), "certificateAuthenticated": true, "independentHostKeyPinned": true, "iap": true, "osAdminLogin": true, "productionControllerVerified": false, "persistentKeyImported": false})
	t.Log("Pinned certificate-authenticated IAP SSH and fixed root identity check passed; no production controller assertion")
}

type limitedLiveOutput struct{ bytes.Buffer }

func (b *limitedLiveOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1024 {
		return 0, errors.New("remote output limit")
	}
	return b.Buffer.Write(p)
}
