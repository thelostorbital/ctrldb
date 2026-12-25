// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

func pbmServiceFixture(t *testing.T) PBMService {
	t.Helper()
	r := serviceFixture(t).Request()
	s, err := RenderPBMService(PBMServiceRequest(r), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPBMRecipeHasOnlyPrivateReadOnlyInputs(t *testing.T) {
	s := pbmServiceFixture(t)
	var body map[string]any
	if json.Unmarshal(s.JSON(), &body) != nil {
		t.Fatal("invalid recipe")
	}
	h := body["HostConfig"].(map[string]any)
	mounts := h["Mounts"].([]any)
	if len(mounts) != 2 || h["Privileged"] != false || h["ReadonlyRootfs"] != true || h["PublishAllPorts"] != false || h["NetworkMode"] != "host" || body["User"] != "10001:10001" {
		t.Fatal("unsafe agent boundary")
	}
	for _, raw := range mounts {
		if raw.(map[string]any)["ReadOnly"] != true {
			t.Fatal("writable input")
		}
	}
	for _, raw := range body["Env"].([]any) {
		if strings.HasPrefix(raw.(string), "PBM_MONGODB_URI=") || strings.Contains(raw.(string), "mongodb://") {
			t.Fatal("credential environment")
		}
	}
	if body["Volumes"] != nil || body["ExposedPorts"] != nil {
		t.Fatal("unexpected volume or listener")
	}
	copy := s.JSON()
	copy[0] = 'x'
	if s.JSON()[0] != '{' {
		t.Fatal("mutable recipe")
	}
	r := s.Request()
	r.ExpiresAt = time.Now().Add(-time.Second)
	if _, err := RenderPBMService(r, time.Now()); err == nil {
		t.Fatal("expired recipe accepted")
	}
}

func TestPBMInspectionRejectsImageAndConfigurationDrift(t *testing.T) {
	s := pbmServiceFixture(t)
	for _, fault := range []string{"none", "omitted empty ports", "unapproved port", "missing volumes", "Mongo image", "writable credential", "wrong command", "wrong user", "missing parent", "extra environment"} {
		t.Run(fault, func(t *testing.T) {
			v := createdInspection(t, Job{body: s.body, name: s.name})
			v["Path"], v["Image"] = "pbm-agent", host.PBMImageConfigDigest
			switch fault {
			case "omitted empty ports":
				delete(v["Config"].(map[string]any), "ExposedPorts")
			case "unapproved port":
				v["Config"].(map[string]any)["ExposedPorts"] = map[string]any{"27017/tcp": map[string]any{}}
			case "missing volumes":
				delete(v["Config"].(map[string]any), "Volumes")
			case "Mongo image":
				v["Image"] = host.MongoImageConfigDigest
			case "writable credential":
				v["Mounts"].([]any)[0].(map[string]any)["RW"] = true
			case "wrong command":
				v["Path"] = "/bin/sh"
			case "wrong user":
				v["Config"].(map[string]any)["User"] = "0:0"
			case "missing parent":
				delete(v["HostConfig"].(map[string]any)["Tmpfs"].(map[string]any), "/etc/pbm")
			case "extra environment":
				v["Config"].(map[string]any)["Env"] = []any{"PBM_MONGODB_URI=synthetic-sensitive"}
			}
			data, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			err = verifyCreatedRecipe(data, s.body, s.name, "pbm-agent", CreationReceipt{ContainerID: testID, DaemonID: "fictional-daemon-id"})
			if (err == nil) != (fault == "none" || fault == "omitted empty ports") {
				t.Fatal("incorrect recipe verification", fault, err)
			}
		})
	}
}
