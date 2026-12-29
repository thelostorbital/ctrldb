// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"strings"
	"testing"
)

func TestHarnessNamespaceSeparatesExplicitManifestNames(t *testing.T) {
	for _, prefix := range []string{TestResourcePrefix, "ctrldb-test-abcdef12-", "ctrldb-test-0123456789abcdef-"} {
		manifest := validHarnessManifest(t)
		isolation := nestedMap(t, manifest, "spec", "testIsolation")
		isolation["namePrefix"] = prefix
		network := nestedMap(t, isolation, "network")
		network["vpc"], network["subnet"], network["nat"] = prefix+"vpc", prefix+"subnet", prefix+"nat"
		document, err := DecodeManifest(marshalManifest(t, manifest))
		if err != nil {
			t.Fatal(err)
		}
		configuration, err := HarnessConfigurationFromManifest(document)
		if err != nil {
			t.Fatal(err)
		}
		names := configuration.Names()
		if configuration.VPC() != names.VPC || configuration.Router() != prefix+"router" || names.NodeTag != prefix+"node" ||
			!IsPermanentHarnessFirewall(names.IAPFirewall) || !IsPermanentHarnessFirewall(names.InternalFirewall) {
			t.Fatalf("wrong namespace: %#v", names)
		}
		if prefix != TestResourcePrefix && !strings.HasSuffix(names.OperatorRole, "_"+strings.TrimSuffix(strings.TrimPrefix(prefix, TestResourcePrefix), "-")) {
			t.Fatal("role namespace missing")
		}
	}
}

func TestHarnessNamespaceRejectsCrossSessionAndMalformedInput(t *testing.T) {
	for _, prefix := range []string{"", "other-test-", "ctrldb-test-abc-", "ctrldb-test-ABCDEFGH-", "ctrldb-test-abcdef12", "ctrldb-test-0123456789abcdef0-", "ctrldb-test-abcdef12--"} {
		if _, err := NamesForHarnessPrefix(prefix); err == nil {
			t.Fatalf("accepted invalid prefix %q", prefix)
		}
	}
	for _, field := range []string{"vpc", "subnet", "nat"} {
		manifest := validHarnessManifest(t)
		isolation := nestedMap(t, manifest, "spec", "testIsolation")
		isolation["namePrefix"] = "ctrldb-test-abcdef12-"
		network := nestedMap(t, isolation, "network")
		for _, key := range []string{"vpc", "subnet", "nat"} {
			network[key] = "ctrldb-test-abcdef12-" + key
		}
		network[field] = "ctrldb-test-ffffffff-" + field
		_, err := DecodeManifest(marshalManifest(t, manifest))
		if !errors.Is(err, ErrManifestPolicyViolation) {
			t.Fatalf("decoder accepted foreign %s: %v", field, err)
		}
	}
	for _, name := range []string{"production-iap-ssh", "ctrldb-test-abcdef12-iap-ssh-extra", "ctrldb-test-abc-internal"} {
		if IsPermanentHarnessFirewall(name) {
			t.Fatalf("protected malformed namespace %q", name)
		}
	}
}
