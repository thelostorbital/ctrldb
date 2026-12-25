// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostpeer"
)

const testID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const versionResponse = `{"ApiVersion":"1.52","MinAPIVersion":"1.44","Os":"linux","Arch":"amd64"}`
const infoResponse = `{"ID":"fictional-daemon-id"}`

func socketServer(t *testing.T, handler http.HandlerFunc) (string, *atomic.Int32) {
	t.Helper()
	// macOS limits Unix socket paths to 104 bytes; Go's normal test temp path
	// can exceed that. This directory contains only synthetic fixture sockets.
	dir, err := os.MkdirTemp("/tmp", "ctrldb-engine-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "engine.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	connections := &atomic.Int32{}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		}}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return path, connections
}

func engineHandler(t *testing.T, inspect http.HandlerFunc) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			t.Errorf("unexpected mutation: %s", r.Method)
		}
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/containers/" + testID + "/json":
			inspect(w, r)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(400)
		}
	}
}

func inspectFixture() map[string]any {
	return map[string]any{
		"Id": testID, "Created": "2026-01-01T00:00:00Z", "ExecIDs": nil,
		"State": map[string]any{"Status": "exited", "Running": false, "Paused": false,
			"Restarting": false, "OOMKilled": false, "Dead": false, "Pid": 0, "ExitCode": 0,
			"Error": "", "StartedAt": "2026-01-01T00:00:01Z", "FinishedAt": "2026-01-01T00:00:02Z"},
		"HostConfig": map[string]any{"RestartPolicy": map[string]any{"Name": "no", "MaximumRetryCount": 0}},
		"Config":     map[string]any{"Env": []string{"SYNTHETIC_SECRET=never-return-this"}},
	}
}

func encodedFixture(t *testing.T, change func(map[string]any)) []byte {
	t.Helper()
	fixture := inspectFixture()
	if change != nil {
		change(fixture)
	}
	data, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestInspectPinnedConnection(t *testing.T) {
	data := encodedFixture(t, nil)
	path, connections := socketServer(t, engineHandler(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) }))
	c, err := openFixture(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.PeerPID() != 42 {
		t.Fatal("peer identity lost")
	}
	for range 2 {
		got, err := c.Inspect(context.Background(), testID)
		if err != nil {
			t.Fatal(err)
		}
		code, exited := got.Exit()
		if !exited || code != 0 || got.ContainerID() != testID || got.DaemonID() != "fictional-daemon-id" || got.Status() != "exited" {
			t.Fatalf("unexpected observation: %+v", got)
		}
		if strings.Contains(fmt.Sprintf("%+v", got), "never-return-this") {
			t.Fatal("secret escaped projection")
		}
	}
	if connections.Load() != 1 {
		t.Fatalf("used %d connections", connections.Load())
	}
	for _, invalid := range []string{"name", testID[:12], strings.ToUpper(testID), testID + "?size=true", "../" + testID} {
		if _, err := c.Inspect(context.Background(), invalid); err == nil {
			t.Fatal("accepted alias or injected path")
		}
	}
}

func TestInspectRejectsAmbiguousState(t *testing.T) {
	cases := map[string]func(map[string]any){
		"wrong ID":            func(o map[string]any) { o["Id"] = strings.Repeat("b", 64) },
		"missing execs":       func(o map[string]any) { delete(o, "ExecIDs") },
		"unknown root":        func(o map[string]any) { o["FutureState"] = true },
		"unknown state":       func(o map[string]any) { o["State"].(map[string]any)["FutureState"] = true },
		"missing boolean":     func(o map[string]any) { delete(o["State"].(map[string]any), "Running") },
		"null boolean":        func(o map[string]any) { o["State"].(map[string]any)["Running"] = nil },
		"running exited":      func(o map[string]any) { o["State"].(map[string]any)["Running"] = true },
		"nonzero PID":         func(o map[string]any) { o["State"].(map[string]any)["Pid"] = 123 },
		"negative exit":       func(o map[string]any) { o["State"].(map[string]any)["ExitCode"] = -1 },
		"future status":       func(o map[string]any) { o["State"].(map[string]any)["Status"] = "finished" },
		"finish before start": func(o map[string]any) { o["State"].(map[string]any)["FinishedAt"] = "2025-01-01T00:00:00Z" },
		"zero start":          func(o map[string]any) { o["State"].(map[string]any)["StartedAt"] = "0001-01-01T00:00:00Z" },
		"missing policy":      func(o map[string]any) { o["HostConfig"] = map[string]any{} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseInspect(encodedFixture(t, change), testID, "fictional-daemon-id"); err == nil {
				t.Fatal("accepted ambiguous response")
			}
		})
	}
}

func TestExitIsNotInferredFromInactivePID(t *testing.T) {
	for _, name := range []string{"restart", "exec", "oom", "error", "created"} {
		t.Run(name, func(t *testing.T) {
			data := encodedFixture(t, func(o map[string]any) {
				s := o["State"].(map[string]any)
				switch name {
				case "restart":
					o["HostConfig"].(map[string]any)["RestartPolicy"].(map[string]any)["Name"] = "always"
				case "exec":
					o["ExecIDs"] = []string{strings.Repeat("b", 64)}
				case "oom":
					s["OOMKilled"] = true
				case "error":
					s["Error"] = "synthetic-sensitive-engine-error"
				case "created":
					s["Status"] = "created"
				}
			})
			got, err := parseInspect(data, testID, "fictional-daemon-id")
			if err != nil {
				t.Fatal(err)
			}
			if _, exited := got.Exit(); exited {
				t.Fatal("unsafe exit observation")
			}
			if strings.Contains(fmt.Sprintf("%+v", got), "sensitive") {
				t.Fatal("raw error leaked")
			}
		})
	}
}

func TestEngineFailuresNeverReconnect(t *testing.T) {
	for _, failure := range []string{"canceled", "disconnect", "oversized", "duplicate", "redirect", "error", "headers"} {
		t.Run(failure, func(t *testing.T) {
			entered := make(chan struct{})
			path, connections := socketServer(t, engineHandler(t, func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				switch failure {
				case "canceled":
					<-r.Context().Done()
				case "disconnect":
					w.Header().Set("Connection", "close")
					_, _ = w.Write(encodedFixture(t, nil))
				case "oversized":
					_, _ = fmt.Fprint(w, strings.Repeat("x", responseLimit+1))
				case "duplicate":
					_, _ = fmt.Fprint(w, `{"Id":"a","Id":"b"}`)
				case "redirect":
					w.Header().Set("Location", "http://example.invalid/secret")
					w.WriteHeader(302)
				case "error":
					w.WriteHeader(500)
					_, _ = fmt.Fprint(w, "synthetic-secret-error")
				case "headers":
					w.Header().Set("X-Oversized", strings.Repeat("x", 32<<10))
					_, _ = w.Write(encodedFixture(t, nil))
				}
			}))
			c, err := openFixture(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if failure == "canceled" {
				go func() { <-entered; cancel() }()
			}
			if _, err := c.Inspect(ctx, testID); err == nil || strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("failure accepted or leaked")
			}
			if _, err := c.Inspect(context.Background(), testID); err == nil {
				t.Fatal("reused failed connection")
			}
			if connections.Load() != 1 {
				t.Fatal("reconnected after ambiguous outcome")
			}
		})
	}
}

func TestAbsenceIsExplicit(t *testing.T) {
	path, _ := socketServer(t, engineHandler(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(404)
		_, _ = fmt.Fprint(w, `{"message":"synthetic-sensitive-detail"}`)
	}))
	c, err := openFixture(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := c.Inspect(context.Background(), testID)
	if !errors.Is(err, ErrAbsent) {
		t.Fatal("absence not distinguished")
	}
	if _, exited := got.Exit(); exited {
		t.Fatal("absence invented successful exit")
	}
}

func TestDiscoveryRejectsUnsupportedEngine(t *testing.T) {
	for _, response := range []string{
		strings.Replace(versionResponse, "1.52", "1.51", 1),
		strings.Replace(versionResponse, "1.44", "1.53", 1),
		strings.Replace(versionResponse, "linux", "windows", 1),
		strings.Replace(versionResponse, "amd64", "arm64", 1),
		strings.Replace(versionResponse, "1.52", "1.052", 1),
		`{"ApiVersion":"1.52","ApiVersion":"1.52"}`,
		versionResponse + ` {}`,
	} {
		t.Run(response, func(t *testing.T) {
			path, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/version" {
					t.Error("continued after rejected discovery")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, response)
			})
			if c, err := openFixture(context.Background(), path); err == nil {
				c.Close()
				t.Fatal("unsupported engine accepted")
			}
		})
	}
}

func openFixture(ctx context.Context, socket string) (*Client, error) {
	return open(ctx, socket, 42, func(*net.UnixConn) (hostpeer.Credentials, error) { return hostpeer.Credentials{PID: 42}, nil })
}
func newGatewayFixture(ctx context.Context, socket string, jobs []Job) (*JobGateway, error) {
	return newJobGateway(ctx, socket, jobs, openFixture)
}
func TestOpenAuthenticatesPeerBeforeSendingHTTP(t *testing.T) {
	for _, mode := range []string{"wrong pid", "wrong uid", "wrong gid", "unavailable", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			var requests atomic.Int32
			path, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(500) })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reader := func(*net.UnixConn) (hostpeer.Credentials, error) {
				p := hostpeer.Credentials{PID: 42}
				switch mode {
				case "wrong pid":
					p.PID = 43
				case "wrong uid":
					p.UID = 1
				case "wrong gid":
					p.GID = 1
				case "unavailable":
					return hostpeer.Credentials{}, errors.New("unavailable")
				case "canceled":
					cancel()
				}
				return p, nil
			}
			if c, err := open(ctx, path, 42, reader); err == nil || c != nil {
				t.Fatal("untrusted peer admitted")
			}
			if requests.Load() != 0 {
				t.Fatal("HTTP sent before peer authentication")
			}
		})
	}
}
func TestOpenRequiresExpectedProcessBeforeDial(t *testing.T) {
	var requests atomic.Int32
	path, connections := socketServer(t, func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(500) })
	for _, pid := range []uint32{0, 1, 0x80000000, 0xffffffff} {
		if c, err := open(context.Background(), path, pid, func(*net.UnixConn) (hostpeer.Credentials, error) {
			t.Fatal("invalid expected PID reached peer read")
			return hostpeer.Credentials{}, nil
		}); err == nil || c != nil {
			t.Fatal("invalid process accepted")
		}
	}
	if requests.Load() != 0 || connections.Load() != 0 {
		t.Fatal("invalid process reached socket")
	}
}
