// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func bootstrapSerialFixture(t *testing.T) (BootstrapHostKeyTarget, string, string) {
	t.Helper()
	target := BootstrapHostKeyTarget{Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a", InstanceID: "1234567890123456789", Name: "example-node", Nonce: strings.Repeat("a", 64), CreatedAt: fixedClock().Add(-time.Minute)}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	record, _ := json.Marshal(struct {
		Schema string `json:"schema"`
		ID     string `json:"instanceId"`
		Nonce  string `json:"nonce"`
		Public string `json:"publicKey"`
	}{"BootstrapHostKeyV1", target.InstanceID, target.Nonce, string(ssh.MarshalAuthorizedKey(key))})
	contents := string(record) + "\n"
	serial, _ := json.Marshal(bootstrapSerialWire{contents, "0", strconv.Itoa(len(contents))})
	instance, _ := json.Marshal(bootstrapInstanceWire{target.InstanceID, target.Name, target.CreatedAt.Format(time.RFC3339Nano), "RUNNING"})
	return target, string(serial), string(instance)
}

func TestBootstrapSerialRejectsLostOrAmbiguousBytes(t *testing.T) {
	_, serial, _ := bootstrapSerialFixture(t)
	if _, err := parseBootstrapSerial([]byte(serial)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(serial, `"start":"0"`, `"start":"1"`, 1),
		strings.Replace(serial, `"start":"0"`, `"start":"00"`, 1),
		strings.Replace(serial, `"start":"0"`, `"start":0`, 1),
		strings.Replace(serial, `"start":"0"`, `"start":null`, 1),
		strings.Replace(serial, `"start":"0"`, `"Start":"0"`, 1),
		strings.Replace(serial, `"next":`, `"extra":true,"next":`, 1),
		strings.Replace(serial, `"next":`, `"next":"0","next":`, 1),
		`{"contents":"x","start":"0","next":"2"}`,
		`{"contents":"x","start":"0","next":"01"}`,
		`{"contents":null,"start":"0","next":"0"}`,
		`{"contents":"","start":"0","next":"0"}`,
		serial + `{}`, strings.Repeat(" ", 8193),
	} {
		if _, err := parseBootstrapSerial([]byte(bad)); err == nil {
			t.Fatal("bad serial accepted")
		}
	}
}

func TestObserveBootstrapHostKeyBindsOriginalVMAndRepeatedContents(t *testing.T) {
	for _, mode := range []string{"valid", "instance drift", "serial drift", "truncated", "permission denied", "canceled", "expired", "wrong nonce"} {
		t.Run(mode, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 5*time.Second)
			target, serial, instance := bootstrapSerialFixture(t)
			if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			instanceKey := "compute_instances_describe_" + target.InstanceID
			serialKey := "compute_instances_get-serial-port-output_" + target.InstanceID
			last := instance
			second := serial
			switch mode {
			case "instance drift":
				last = strings.Replace(instance, target.InstanceID, "1234567890123456790", 1)
			case "serial drift":
				second = strings.Replace(serial, target.Nonce, strings.Repeat("b", 64), 1)
			case "truncated":
				second = strings.Replace(serial, `"start":"0"`, `"start":"1"`, 1)
			case "wrong nonce":
				target.Nonce = strings.Repeat("c", 64)
			}
			scriptResponseSequence(t, sdk, instanceKey, instance, instance, last)
			scriptResponseSequence(t, sdk, serialKey, serial, second)
			if mode == "permission denied" {
				if err := os.WriteFile(filepath.Join(sdk, "responses", serialKey+".1.exit"), []byte("1"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			if mode == "expired" {
				calls := 0
				client.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					return fixedClock().Add(time.Minute)
				}
			}
			v, err := client.ObserveBootstrapHostKey(ctx, target)
			if mode != "valid" {
				if err == nil || v.FreshFor(target, fixedClock()) {
					t.Fatal("invalid observation admitted")
				}
				if mode == "canceled" {
					if _, e := os.Stat(filepath.Join(sdk, "commands.log")); !os.IsNotExist(e) {
						t.Fatal("canceled request dispatched")
					}
				}
				return
			}
			if err != nil || !v.FreshFor(target, fixedClock()) || v.FreshFor(target, fixedClock().Add(time.Minute)) {
				t.Fatal("valid observation refused", err)
			}
			key, err := v.PublicKey()
			if err != nil || key.Type() != ssh.KeyAlgoED25519 {
				t.Fatal("public key missing")
			}
			altered := target
			altered.InstanceID = "1234567890123456790"
			if v.FreshFor(altered, fixedClock()) {
				t.Fatal("foreign binding")
			}
			// The original VM is read three times by numeric ID, never by name,
			// and its serial port 4 is read twice from the start.
			describes, serialReads := 0, 0
			for _, request := range client.googleIdentity.base.(*gcloudEmulation).sent() {
				path := request.URL.Path
				switch {
				case strings.HasSuffix(path, "/instances/"+target.InstanceID):
					describes++
				case strings.HasSuffix(path, "/instances/"+target.InstanceID+"/serialPort"):
					serialReads++
					if request.URL.Query().Get("port") != "4" || request.URL.Query().Get("start") != "0" {
						t.Fatal("wrong serial port window", request.URL.RawQuery)
					}
				case strings.HasSuffix(path, "/instances/"+target.Name):
					t.Fatal("instance read by name")
				}
			}
			if describes != 3 || serialReads != 2 {
				t.Fatal("wrong observation sequence", describes, serialReads)
			}
		})
	}
}
