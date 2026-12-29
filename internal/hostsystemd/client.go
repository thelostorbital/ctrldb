// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostsystemd discovers the local system manager through a private,
// non-reconnecting D-Bus connection. Definition loading requires a durable
// operation authority; startup requires a separate durable start authority.
// No method enables, replaces, stops or removes a service.
// Discovery and loaded definitions are not host ownership or cleanup proof.
package hostsystemd

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
)

const service = "org.freedesktop.systemd1"
const manager = service + ".Manager"
const managerPath = dbus.ObjectPath("/org/freedesktop/systemd1")
const busName = "org.freedesktop.DBus"
const timeout = 10 * time.Second

var errManager = errors.New("system manager identity or response unverified; preserve operation state")
var uniqueName = regexp.MustCompile(`^:[0-9]+\.[0-9]+$`)

type Client struct {
	state *connectionState
}

type connectionState struct {
	referenceAttempted atomic.Bool
	conn               *dbus.Conn
	owner              atomic.Value
	untrusted          atomic.Bool
	gate               chan struct{}
	jobs               atomic.Pointer[jobFeed]
}

// Open never consults DBUS_* environment variables or a session bus. The caller
// must independently bind this trusted host to its approved GCP instance. The
// connection closes when ctx ends, so ctx must cover every later use.
func Open(ctx context.Context) (*Client, error) {
	return open(ctx, ctx)
}

// OpenRetained is Open for a session of several commands: ctx bounds only the
// connection's setup, and the connection then lasts until Close. Each later
// call has its own context. Live attempt 180 opened it with the stop-services
// command's context, so the stop-engine command found it closed.
func OpenRetained(ctx context.Context) (*Client, error) {
	if ctx == nil {
		return nil, errManager
	}
	return open(ctx, context.WithoutCancel(ctx))
}

func open(ctx, lifetime context.Context) (*Client, error) {
	if ctx == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errManager
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "unix", "/run/dbus/system_bus_socket")
	if err != nil {
		return nil, errManager
	}
	return openConnection(ctx, lifetime, conn)
}

// Test seam uses an already connected synthetic wire. It is not a production
// alternate address, credential or operating-system override.
func openConnection(ctx, lifetime context.Context, wire net.Conn) (*Client, error) {
	if ctx == nil || lifetime == nil || wire == nil {
		return nil, errManager
	}
	setup, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	deadline, _ := setup.Deadline()
	if wire.SetDeadline(deadline) != nil {
		_ = wire.Close()
		return nil, errManager
	}
	stop := context.AfterFunc(setup, func() { _ = wire.Close() })
	defer stop()
	c := &Client{state: &connectionState{gate: make(chan struct{}, 1)}}
	c.state.owner.Store("")
	conn, err := dbus.NewConn(wire, dbus.WithContext(lifetime), dbus.WithSignalHandler(&jobSignalHandler{state: c.state}), dbus.WithIncomingInterceptor(func(m *dbus.Message) {
		if m.Type != dbus.TypeMethodReply && m.Type != dbus.TypeError {
			return
		}
		sender, ok := m.Headers[dbus.FieldSender].Value().(string)
		if !ok || (sender != busName && sender != c.state.owner.Load().(string)) {
			c.state.untrusted.Store(true)
		}
	}))
	if err != nil {
		_ = wire.Close()
		return nil, errManager
	}
	c.state.conn = conn
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	if conn.Auth([]dbus.Auth{dbus.AuthExternal("0")}) != nil || conn.Hello() != nil || setup.Err() != nil || c.state.untrusted.Load() {
		return nil, errManager
	}
	if err := c.verifyOwner(setup, true); err != nil {
		return nil, err
	}
	if !stop() || setup.Err() != nil || wire.SetDeadline(time.Time{}) != nil {
		return nil, errManager
	}
	good = true
	return c, nil
}
func (c *Client) Close() {
	if c != nil && c.state != nil && c.state.conn != nil {
		_ = c.state.conn.Close()
	}
}

func (c *Client) busCall(ctx context.Context, method string, args ...any) *dbus.Call {
	return c.state.conn.BusObject().CallWithContext(ctx, busName+"."+method, dbus.FlagNoAutoStart, args...)
}
func (c *Client) verifyOwner(ctx context.Context, first bool) error {
	var owner string
	if c.busCall(ctx, "GetNameOwner", service).Store(&owner) != nil || len(owner) > 128 || !uniqueName.MatchString(owner) {
		c.Close()
		return errManager
	}
	if !first && owner != c.state.owner.Load().(string) {
		c.Close()
		return errManager
	}
	var uid, pid uint32
	if c.busCall(ctx, "GetConnectionUnixUser", owner).Store(&uid) != nil || uid != 0 || c.busCall(ctx, "GetConnectionUnixProcessID", owner).Store(&pid) != nil || pid != 1 || c.state.untrusted.Load() {
		c.Close()
		return errManager
	}
	if first {
		c.state.owner.Store(owner)
	}
	return nil
}

// Namespace is a read observation for exactly the two rendered units. It cannot
// authorize file replacement, service startup, adoption or deletion. Installation
// must freshly Revalidate and check files/drop-ins throughout Paths before writes.
type Namespace struct {
	client       *Client
	digest       string
	names, paths []string
}

func (n Namespace) EngineSHA256() string { return n.digest }
func (n Namespace) Paths() []string      { return slices.Clone(n.paths) }
func (n Namespace) Units() []string      { return slices.Clone(n.names) }
func (n Namespace) Revalidate(ctx context.Context) error {
	if n.client == nil || n.digest == "" {
		return errManager
	}
	fresh, err := n.client.discover(ctx, n.names)
	if err != nil || !slices.Equal(fresh, n.paths) || verifyUnitFiles(ctx, fresh, n.names) != nil {
		return errManager
	}
	fresh, err = n.client.discover(ctx, n.names)
	if err != nil || !slices.Equal(fresh, n.paths) {
		return errManager
	}
	return nil
}
func (c *Client) DiscoverEmptyNamespace(ctx context.Context, files host.EngineFiles) (Namespace, error) {
	if files.SHA256() == "" {
		return Namespace{}, errManager
	}
	names := []string{files.ContainerdUnitName(), files.UnitName()}
	paths, err := c.discover(ctx, names)
	if err != nil {
		return Namespace{}, err
	}
	n := Namespace{client: c, digest: files.SHA256(), names: names, paths: paths}
	if err := n.Revalidate(ctx); err != nil {
		return Namespace{}, err
	}
	return n, nil
}

type unitFile struct{ Path, State string }

func (c *Client) discover(ctx context.Context, names []string) ([]string, error) {
	if c == nil || c.state == nil || c.state.conn == nil || ctx == nil || len(names) < 1 || len(names) > 2 {
		return nil, errManager
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case c.state.gate <- struct{}{}:
		defer func() { <-c.state.gate }()
	case <-ctx.Done():
		return nil, errManager
	}
	if err := c.verifyOwner(ctx, false); err != nil {
		return nil, err
	}
	if c.checkEnvironment(ctx) != nil {
		return nil, errManager
	}
	obj := c.state.conn.Object(c.state.owner.Load().(string), managerPath)
	var value dbus.Variant
	call := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, manager, "UnitPath")
	if call.Store(&value) != nil {
		return nil, errManager
	}
	paths, ok := value.Value().([]string)
	if !ok || !validPaths(paths) {
		return nil, errManager
	}
	var files []unitFile
	if obj.CallWithContext(ctx, manager+".ListUnitFilesByPatterns", dbus.FlagNoAutoStart, []string{}, names).Store(&files) != nil || len(files) != 0 {
		return nil, errManager
	}
	for _, name := range names {
		err := obj.CallWithContext(ctx, manager+".GetUnit", dbus.FlagNoAutoStart, name).Err
		var remote dbus.Error
		if !errors.As(err, &remote) || remote.Name != service+".NoSuchUnit" {
			return nil, errManager
		}
	}
	if c.state.untrusted.Load() || ctx.Err() != nil || c.verifyOwner(ctx, false) != nil {
		c.Close()
		return nil, errManager
	}
	return slices.Clone(paths), nil
}
func validPaths(paths []string) bool {
	if len(paths) == 0 || len(paths) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if len(p) > 4096 || !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || strings.ContainsAny(p, "\x00\r\n\t") || seen[p] {
			return false
		}
		seen[p] = true
	}
	// Installation separately requires its fixed destination in this search path.
	return true
}
