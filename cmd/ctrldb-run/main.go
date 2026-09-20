// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// ctrldb-run executes one admitted native host operation over an inherited
// Unix stream. The enrolling agent owns FD3 and independently pins its session
// key. No network listener, shell command, or controller private key is accepted.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostpeer"
)

var releaseKeyBase64 string
var releaseVersion string

type operationInput struct {
	Schema           string                `json:"schema"`
	Request          hostoperation.Request `json:"request"`
	Manifest         json.RawMessage       `json:"manifest"`
	RuntimeDirectory string                `json:"runtimeDirectory"`
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stderr))
}
func run(ctx context.Context, args []string, diagnostics io.Writer) int {
	fail := func(message string) int { _, _ = fmt.Fprintln(diagnostics, message); return 1 }
	if len(args) == 0 || args[0] != "initialize" {
		return fail("expected initialize")
	}
	flags := flag.NewFlagSet("initialize", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "installed stack directory")
	keyDigest := flags.String("session-key-sha256", "", "independently enrolled controller key digest")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || filepath.Dir(*stack) != "/opt" || !hostlayout.ValidStackName(filepath.Base(*stack)) || filepath.Clean(*stack) != *stack {
		return fail("invalid runner arguments")
	}
	decoded, err := hex.DecodeString(*keyDigest)
	if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != *keyDigest {
		return fail("invalid controller key pin")
	}
	releaseKey, err := base64.StdEncoding.Strict().DecodeString(releaseKeyBase64)
	if err != nil || len(releaseKey) == 0 || releaseVersion == "" {
		return fail("runner release trust is not configured")
	}
	if ctx == nil || ctx.Err() != nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return fail("runner requires an active root Linux AMD64 session")
	}
	inherited := os.NewFile(3, "controller-channel")
	if inherited == nil {
		return fail("controller channel unavailable")
	}
	conn, err := net.FileConn(inherited)
	_ = inherited.Close()
	if err != nil {
		return fail("controller channel unavailable")
	}
	defer func() { _ = conn.Close() }()
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return fail("controller channel must be an inherited Unix stream")
	}
	peer, err := hostpeer.Read(unix)
	if err != nil || peer.UID != 0 || peer.GID != 0 {
		return fail("controller peer credentials rejected")
	}
	before, err := os.Lstat(*stack)
	if err != nil || !before.IsDir() {
		return fail("installed stack unavailable")
	}
	root, err := os.OpenRoot(*stack)
	if err != nil {
		return fail("installed stack unavailable")
	}
	defer func() { _ = root.Close() }()
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0700 || !hostfs.RootOwnedByCurrentUser(root) {
		return fail("installed stack identity rejected")
	}
	sessionKey, err := readPrivateInput(root, "controller-session.pub", ed25519.PublicKeySize)
	sum := sha256.Sum256(sessionKey)
	if err != nil || len(sessionKey) != ed25519.PublicKeySize || hex.EncodeToString(sum[:]) != *keyDigest {
		return fail("enrolled controller key rejected")
	}
	raw, err := readPrivateInput(root, "operation-input.json", 2<<20)
	if err != nil {
		return fail("operation input unavailable")
	}
	var input operationInput
	if json.Unmarshal(raw, &input) != nil {
		return fail("operation input rejected")
	}
	canonical, err := json.Marshal(input)
	if err != nil || !bytes.Equal(raw, canonical) || input.Schema != "HostRunnerInputV1" {
		return fail("operation input is not canonical")
	}
	document, err := config.DecodeManifest(input.Manifest)
	if err != nil {
		return fail("manifest rejected")
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil || configuration.Revision() != input.Request.ManifestSHA256 || configuration.Project() != input.Request.Project || configuration.Zone() != input.Request.Zone {
		return fail("manifest identity differs from requested operation")
	}
	if _, err := host.RenderProvisionedStack(configuration); err != nil {
		return fail("unsupported host profile")
	}
	var projection struct {
		Spec struct {
			Host struct {
				StackDir string `json:"stackDir"`
				DataDisk struct {
					Mount      string `json:"mount"`
					DeviceName string `json:"deviceName"`
				} `json:"dataDisk"`
			} `json:"host"`
			MongoDB struct {
				ReplicaSet string `json:"replicaSet"`
				TLS        struct {
					ServerCertDays int `json:"serverCertDays"`
				} `json:"tls"`
			} `json:"mongodb"`
		} `json:"spec"`
	}
	if json.Unmarshal(document.JSON(), &projection) != nil || projection.Spec.Host.StackDir != *stack || projection.Spec.Host.DataDisk.DeviceName != input.Request.DataDevice || input.Request.BootDevice != configuration.Instance()+"-boot" || projection.Spec.MongoDB.ReplicaSet != input.Request.ReplicaSet {
		return fail("host layout differs from manifest")
	}
	layout, err := hostlayout.New(*stack, projection.Spec.Host.DataDisk.Mount)
	if err != nil {
		return fail("host layout rejected")
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		return fail("host engine profile rejected")
	}
	address, err := netip.ParseAddr(configuration.PrivateAddress())
	if err != nil {
		return fail("private address rejected")
	}
	bundle, err := hostinstall.Inspect(ctx, root, releaseKey)
	if err != nil || bundle.Version() != releaseVersion || bundle.Digest() != input.Request.BundleSHA256 {
		return fail("installed release differs from admitted build")
	}
	prepared, err := hostoperation.PrepareInitialization(ctx, input.Request, engine, address, input.RuntimeDirectory, time.Now().UTC().Truncate(time.Second), 365*24*time.Hour, time.Duration(projection.Spec.MongoDB.TLS.ServerCertDays)*24*time.Hour)
	if err != nil {
		return fail("host material preparation rejected")
	}
	defer func() { _ = prepared.Close() }()
	channel, err := prepared.OpenControllerChannel(ctx, conn, root, sessionKey, releaseKey)
	if err != nil {
		return fail("controller admission failed; preserve installed state and any claim")
	}
	defer channel.Close()
	initialized, err := prepared.Initialize(channel.Context())
	if err != nil {
		return fail("initialization incomplete; preserve claim and investigate")
	}
	defer initialized.Close()
	if channel.ServeProtection(initialized, configuration) != nil {
		return fail("controller session ended without terminal closure; preserve claim and receipts")
	}
	return fail("terminal operation closure is not implemented; preserve claim and receipts")
}
