// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

type fakeBus struct {
	automation                              *automationBus
	boot                                    *enableBus
	runner                                  *runnerBus
	startup                                 *startBus
	pendingSignals                          []*dbus.Message
	environment                             []string
	environmentWrongType, environmentDenied bool
	definitions                             *definitionBus
	mu                                      sync.Mutex
	owner                                   string
	uid, pid                                uint32
	paths                                   []string
	installed, loaded, denied, forged       bool
	calls                                   []string
}

func fixtureFiles(t *testing.T) host.EngineFiles {
	t.Helper()
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	return files
}
func wireFixture(t *testing.T, b *fakeBus) (net.Conn, <-chan struct{}) {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("synthetic bus did not exit")
		}
	})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		reader := bufio.NewReader(server)
		zero, err := reader.ReadByte()
		if err != nil || zero != 0 {
			return
		}
		line, err := reader.ReadString('\n')
		if err != nil || line != "AUTH\r\n" {
			t.Error("unexpected authentication preface")
			return
		}
		_, _ = fmt.Fprint(server, "REJECTED EXTERNAL\r\n")
		line, err = reader.ReadString('\n')
		if err != nil || line != "AUTH EXTERNAL\r\n" {
			t.Error("unexpected auth mechanism")
			return
		}
		_, _ = fmt.Fprint(server, "OK 0123456789abcdef0123456789abcdef\r\n")
		line, err = reader.ReadString('\n')
		if err != nil || line != "BEGIN\r\n" {
			t.Error("unexpected auth completion")
			return
		}
		serial := uint32(1)
		for {
			request, err := dbus.DecodeMessage(reader)
			if err != nil {
				return
			}
			reply := b.reply(t, request)
			if reply == nil {
				return
			}
			b.mu.Lock()
			messages := append([]*dbus.Message(nil), b.pendingSignals...)
			b.pendingSignals = nil
			b.mu.Unlock()
			messages = append(messages, reply)
			for _, message := range messages {
				var buf bytes.Buffer
				if err := message.EncodeTo(&buf, binary.LittleEndian); err != nil {
					t.Error(err)
					return
				}
				data := buf.Bytes()
				binary.LittleEndian.PutUint32(data[8:12], serial)
				serial++
				if _, err := server.Write(data); err != nil {
					return
				}
			}
		}
	}()
	return client, done
}
func (b *fakeBus) reply(t *testing.T, r *dbus.Message) *dbus.Message {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	method := r.Headers[dbus.FieldMember].Value().(string)
	b.calls = append(b.calls, method)
	if method != "Hello" && r.Flags != dbus.FlagNoAutoStart {
		t.Error("read can auto-activate a service")
	}
	m := &dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(r.Serial()), dbus.FieldSender: dbus.MakeVariant(busName), dbus.FieldDestination: dbus.MakeVariant(":1.400"),
	}}
	if b.runner != nil {
		if reply, handled := b.runner.reply(t, b, r, m, method); handled {
			return reply
		}
	}
	if b.automation != nil {
		if reply, handled := b.automation.reply(t, b, r, m, method); handled {
			return reply
		}
	}
	if method == "EnableUnitFiles" && b.boot != nil {
		return b.boot.reply(t, b, r, m)
	}
	switch method {
	case "AddMatch", "Subscribe", "StartUnit", "StopUnit":
		if b.startup == nil {
			t.Errorf("unexpected start subscription or mutation: %s", method)
			return nil
		}
		return b.startup.reply(t, b, r, m, method)
	case "Hello":
		m.Body = []any{":1.400"}
	case "GetNameOwner":
		m.Body = []any{b.owner}
	case "GetConnectionUnixUser":
		m.Body = []any{b.uid}
	case "GetConnectionUnixProcessID":
		m.Body = []any{b.pid}
	case "Get":
		if len(r.Body) == 2 && r.Body[0] != manager && b.definitions != nil {
			m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
			if b.startup != nil {
				if value, ok := b.startup.property(r, b.definitions); ok {
					m.Body = []any{value}
					break
				}
			}
			m.Body = []any{b.definitions.property(t, r)}
			break
		}
		if len(r.Body) != 2 || r.Body[0] != manager || (r.Body[1] != "UnitPath" && r.Body[1] != "Environment") {
			t.Error("queried unexpected property")
		}
		m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
		if b.forged {
			m.Headers[dbus.FieldSender] = dbus.MakeVariant(":1.999")
		}
		if r.Body[1] == "Environment" {
			m.Body = []any{dbus.MakeVariant(append([]string(nil), b.environment...))}
			if b.environmentWrongType {
				m.Body = []any{dbus.MakeVariant("wrong-type")}
			}
			if b.environmentDenied {
				m.Type = dbus.TypeError
				m.Headers[dbus.FieldErrorName] = dbus.MakeVariant(busName + ".Error.AccessDenied")
				m.Body = []any{"synthetic-sensitive-environment"}
			}
		} else {
			m.Body = []any{dbus.MakeVariant(append([]string(nil), b.paths...))}
		}
	case "ListUnitFilesByPatterns":
		m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
		if len(r.Body) != 2 {
			t.Error("invalid file-list query")
		} else {
			patterns, ok := r.Body[1].([]string)
			if !ok || len(patterns) != 2 || patterns[0] != "ctrldb-example-containerd.service" || patterns[1] != "ctrldb-example-engine.service" {
				t.Error("unbounded or incorrect unit patterns")
			}
		}
		files := []unitFile{}
		if b.definitions != nil {
			d := b.definitions
			files = []unitFile{{filepath.Join(d.directory, d.files.ContainerdUnitName()), "static"}, {filepath.Join(d.directory, d.files.UnitName()), "disabled"}}
		}
		if b.boot != nil && b.boot.enabled && len(files) == 2 {
			files[1].State = "enabled"
		}
		if b.installed {
			files = append(files, unitFile{"/etc/systemd/system/ctrldb-example-engine.service", "disabled"})
		}
		m.Body = []any{files}
	case "GetUnit":
		m.Headers[dbus.FieldSender] = dbus.MakeVariant(b.owner)
		if b.definitions != nil && len(r.Body) == 1 && b.definitions.loaded[r.Body[0].(string)] {
			m.Body = []any{unitPath(r.Body[0].(string))}
			break
		}
		if b.loaded {
			m.Body = []any{dbus.ObjectPath("/org/freedesktop/systemd1/unit/synthetic")}
			break
		}
		m.Type = dbus.TypeError
		name := service + ".NoSuchUnit"
		if b.denied {
			name = busName + ".Error.AccessDenied"
		}
		m.Headers[dbus.FieldErrorName] = dbus.MakeVariant(name)
		m.Body = []any{"synthetic-sensitive-diagnostic"}
	case "LoadUnit", "RefUnit":
		if b.definitions == nil {
			t.Errorf("unauthorized unit load: %s", method)
			return nil
		}
		return b.definitions.reply(t, b, r, m, method)
	default:
		t.Errorf("unexpected method (mutation forbidden): %s", method)
		m.Body = []any{"unexpected"}
	}
	m.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(m.Body...))
	return m
}
func defaultBus(t *testing.T) *fakeBus {
	t.Helper()
	return &fakeBus{owner: ":1.0", pid: 1, paths: []string{t.TempDir(), t.TempDir(), t.TempDir()}}
}
func openFixture(t *testing.T, b *fakeBus) *Client {
	t.Helper()
	wire, _ := wireFixture(t, b)
	c, err := openConnection(context.Background(), context.Background(), wire)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// A maintenance session runs each command under its own context and keeps one
// manager connection between them.
func TestRetainedConnectionOutlivesTheCommandThatOpenedIt(t *testing.T) {
	for _, retained := range []bool{true, false} {
		wire, _ := wireFixture(t, defaultBus(t))
		command, finish := context.WithCancel(context.Background())
		lifetime := command
		if retained {
			lifetime = context.WithoutCancel(command)
		}
		c, err := openConnection(command, lifetime, wire)
		if err != nil {
			finish()
			t.Fatal(err)
		}
		if err := c.verifyOwner(context.Background(), false); err != nil {
			finish()
			t.Fatal("open connection refused", err)
		}
		finish()
		if !retained {
			select {
			case <-c.state.conn.Context().Done():
			case <-time.After(10 * time.Second):
				t.Fatal("ordinary connection outlived its context")
			}
		}
		if err := c.verifyOwner(context.Background(), false); (err == nil) != retained {
			t.Fatal("wrong connection lifetime", retained, err)
		}
		c.Close()
	}
}

func TestDiscoveryUsesAuthenticatedManagerAndOnlyReadMethods(t *testing.T) {
	b := defaultBus(t)
	c := openFixture(t, b)
	n, err := c.DiscoverEmptyNamespace(context.Background(), fixtureFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	if n.EngineSHA256() == "" || len(n.Paths()) != 3 || len(n.Units()) != 2 {
		t.Fatal("lost namespace bindings")
	}
	paths, names := n.Paths(), n.Units()
	paths[0] = "/changed"
	names[0] = "other.service"
	if err := n.Revalidate(context.Background()); err != nil {
		t.Fatal(err)
	}
	copy := *c
	copy.Close()
	if err := n.Revalidate(context.Background()); err == nil {
		t.Fatal("reconnected after shared connection closed")
	}
}
func TestDiscoveryRejectsWrongManagerIdentity(t *testing.T) {
	for _, mode := range []string{"uid", "pid", "owner"} {
		t.Run(mode, func(t *testing.T) {
			b := defaultBus(t)
			switch mode {
			case "uid":
				b.uid = 1000
			case "pid":
				b.pid = 42
			case "owner":
				b.owner = service
			}
			wire, _ := wireFixture(t, b)
			if c, err := openConnection(context.Background(), context.Background(), wire); err == nil {
				c.Close()
				t.Fatal("unverified manager accepted")
			}
		})
	}
}
func TestNamespaceConflictsAndPermissionErrorsAreNotAbsence(t *testing.T) {
	for _, mode := range []string{"installed", "loaded", "denied", "paths", "forged"} {
		t.Run(mode, func(t *testing.T) {
			b := defaultBus(t)
			c := openFixture(t, b)
			copy := *c
			b.mu.Lock()
			switch mode {
			case "installed":
				b.installed = true
			case "loaded":
				b.loaded = true
			case "denied":
				b.denied = true
			case "paths":
				b.paths = []string{"/tmp/../foreign"}
			case "forged":
				b.forged = true
			}
			b.mu.Unlock()
			_, err := c.DiscoverEmptyNamespace(context.Background(), fixtureFiles(t))
			if err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("conflict accepted or provider diagnostic leaked")
			}
			if mode == "forged" {
				if _, err := copy.DiscoverEmptyNamespace(context.Background(), fixtureFiles(t)); err == nil {
					t.Fatal("copied client bypassed forged-sender fence")
				}
			}
		})
	}
}
func TestRevalidationDetectsOwnerPathsAndUnitDrift(t *testing.T) {
	for _, mode := range []string{"owner", "paths", "unit"} {
		t.Run(mode, func(t *testing.T) {
			b := defaultBus(t)
			c := openFixture(t, b)
			n, err := c.DiscoverEmptyNamespace(context.Background(), fixtureFiles(t))
			if err != nil {
				t.Fatal(err)
			}
			b.mu.Lock()
			switch mode {
			case "owner":
				b.owner = ":1.2"
			case "paths":
				b.paths = append(b.paths, "/another/path")
			case "unit":
				b.installed = true
			}
			b.mu.Unlock()
			if err := n.Revalidate(context.Background()); err == nil {
				t.Fatal("stale discovery accepted")
			}
		})
	}
}
func TestAuthenticationCancellationClosesWire(t *testing.T) {
	wire, server := net.Pipe()
	defer func() { _ = server.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	reached := make(chan struct{})
	go func() { var one [1]byte; _, _ = server.Read(one[:]); close(reached); cancel() }()
	if c, err := openConnection(ctx, ctx, wire); err == nil {
		c.Close()
		t.Fatal("canceled authentication accepted")
	}
	<-reached
}
func TestUnitPathValidation(t *testing.T) {
	for _, paths := range [][]string{nil, {"/etc/systemd/system", "/etc/systemd/system"}, {"relative"}, {"/"}, {"/etc/systemd/system/../system"}, {"/etc/systemd/system", "/bad\npath"}} {
		if validPaths(paths) {
			t.Fatal("ambiguous unit paths accepted")
		}
	}
}
func TestProductionDiscoveryRefusesUnsupportedHost(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("test verifies unsupported-host refusal")
	}
	if c, err := Open(context.Background()); err == nil {
		c.Close()
		t.Fatal("unsupported host connected")
	}
}

func TestDiscoveryRejectsFilesystemOverrideAfterManagerAbsence(t *testing.T) {
	b := defaultBus(t)
	c := openFixture(t, b)
	if err := os.Mkdir(b.paths[0]+"/service.d", 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DiscoverEmptyNamespace(context.Background(), fixtureFiles(t)); err == nil {
		t.Fatal("manager absence bypassed inherited filesystem override")
	}
}
