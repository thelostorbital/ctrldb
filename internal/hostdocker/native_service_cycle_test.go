// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

type nativeCycleService struct {
	Creation  ServiceCreationReceipt
	CreatedAt time.Time
	Stopped   *ServiceStoppedReceipt
}

type nativeCycleState struct {
	RenderedAt, ExpiresAt time.Time
	Services              map[string]*nativeCycleService
}

// This opt-in rehearsal creates, stops and starts again the two fixed services
// on a separately owned disposable host whose engine is already running. The
// outer script pulls the pinned images, writes a minimal unauthenticated
// configuration and reboots between "stop" and "resume". Its journals compare
// saved copies, as the host does.
func TestNativeServiceStopAndStartCycle(t *testing.T) {
	phase := os.Getenv("CTRLDB_NATIVE_SERVICE_CYCLE")
	if phase == "" {
		t.Skip("requires explicitly owned disposable native host")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		t.Fatal("requires root Linux amd64")
	}
	layout, err := hostlayout.New(os.Getenv("CTRLDB_NATIVE_STACK"), os.Getenv("CTRLDB_NATIVE_MOUNT"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.ParseUint(os.Getenv("CTRLDB_NATIVE_ENGINE_PID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	open := func() *Client {
		t.Helper()
		c, err := Open(ctx, filepath.Join("/run", layout.StackName()+"-engine", "engine.sock"), uint32(pid))
		if err != nil {
			t.Fatal("engine connection", err)
		}
		t.Cleanup(c.Close)
		return c
	}
	path := os.Getenv("CTRLDB_NATIVE_SERVICE_STATE")
	state := nativeCycleState{Services: map[string]*nativeCycleService{}}
	if phase == "create" {
		state.RenderedAt = walltime.Now().Truncate(time.Second)
		state.ExpiresAt = state.RenderedAt.Add(20 * time.Minute)
	} else {
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &state) != nil {
			t.Fatal("rehearsal state", err)
		}
	}
	request := MongoServiceRequest{Layout: layout, ClaimSHA256: strings.Repeat("c", 64), BundleSHA256: strings.Repeat("d", 64), OperationID: "op-0000000000000001", ExpiresAt: state.ExpiresAt}
	mongo, err := RenderMongoService(request, state.RenderedAt)
	if err != nil {
		t.Fatal(err)
	}
	pbm, err := RenderPBMService(PBMServiceRequest(request), state.RenderedAt)
	if err != nil {
		t.Fatal(err)
	}
	save := func() {
		t.Helper()
		raw, err := json.Marshal(state)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("save rehearsal state", err)
		}
	}
	until := walltime.Now().Add(3 * time.Minute).Truncate(time.Second)
	switch phase {
	case "create":
		c := open()
		for _, service := range []struct {
			kind, schema, name, digest string
			body                       []byte
		}{{"mongodb", "HostMongoServiceCreationV1", mongo.name, mongo.digest, mongo.body}, {"pbm", "HostPBMServiceCreationV1", pbm.name, pbm.digest, pbm.body}} {
			data, err := c.exchange(ctx, http.MethodPost, api+"/containers/create?name="+service.name, service.body, http.StatusCreated, nil)
			var created struct{ Id string }
			if err != nil || json.Unmarshal(data, &created) != nil || !fullID.MatchString(created.Id) {
				t.Fatal("create", service.kind, err)
			}
			if _, err := c.exchange(ctx, http.MethodPost, api+"/containers/"+created.Id+"/start", nil, http.StatusNoContent, nil); err != nil {
				t.Fatal("start", service.kind, err)
			}
			data, err = c.get(ctx, api+"/containers/"+created.Id+"/json")
			if err != nil {
				t.Fatal("inspect", service.kind, err)
			}
			obj, err := object(data, inspectKeys)
			var at string
			if err != nil || field(obj, "Created", &at) != nil {
				t.Fatal("inspection", service.kind, err)
			}
			createdAt, err := time.Parse(time.RFC3339Nano, at)
			if err != nil {
				t.Fatal(err)
			}
			state.Services[service.kind] = &nativeCycleService{CreatedAt: createdAt.UTC(),
				Creation: ServiceCreationReceipt{Schema: service.schema, DaemonID: c.daemonID, ContainerID: created.Id, ServiceSHA256: service.digest, Name: service.name, ObservedAt: walltime.Now()}}
		}
		save()
	case "stop":
		for _, kind := range []string{"pbm", "mongodb"} {
			c, service := open(), state.Services[kind]
			var stop ServiceStop
			var err error
			if kind == "pbm" {
				stop, err = c.PreparePBMServiceStop(ctx, pbm, service.Creation, service.CreatedAt, until, &stopJournal{})
			} else {
				stop, err = c.PrepareMongoServiceStop(ctx, mongo, service.Creation, service.CreatedAt, until, &stopJournal{})
			}
			if err != nil {
				t.Fatal("prepare stop", kind, err)
			}
			if _, err := stop.Signal(ctx); err != nil {
				t.Fatal("signal", kind, err)
			}
			for {
				stopped, pending, err := stop.InspectStopped(ctx)
				if err != nil {
					t.Fatal("stopped", kind, err)
				}
				if !pending {
					service.Stopped = &stopped
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
			if err := stop.RecheckStopped(ctx); err != nil {
				t.Fatal("recheck stopped", kind, err)
			}
			t.Log("stopped", kind, "in", service.Stopped.ProviderFinishedAt.Sub(service.Stopped.Signal.AcknowledgedAt))
		}
		save()
	case "resume":
		for _, kind := range []string{"mongodb", "pbm"} {
			c, service, journal := open(), state.Services[kind], &resumeJournal{cancel: func() {}}
			var resume ServiceResume
			var err error
			if kind == "pbm" {
				resume, err = c.PreparePBMServiceResume(ctx, pbm, *service.Stopped, until, journal)
			} else {
				resume, err = c.PrepareMongoServiceResume(ctx, mongo, *service.Stopped, until, journal)
			}
			if err != nil {
				t.Fatal("prepare start", kind, err)
			}
			if _, err := resume.Start(ctx); err != nil {
				t.Fatal("start again", kind, err)
			}
			if _, err := resume.InspectRunning(ctx); err != nil {
				t.Fatal("running again", kind, err)
			}
			if err := resume.RecheckRunning(ctx); err != nil {
				t.Fatal("recheck running", kind, err)
			}
			if err := resume.ReobserveRunning(ctx, until, journal); err != nil {
				t.Fatal("reobserve running", kind, err)
			}
		}
	default:
		t.Fatal("unknown phase", phase)
	}
}
