// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"regexp"
	"strings"
)

var harnessPrefixPattern = regexp.MustCompile(`^ctrldb-test-(?:[0-9a-f]{8,16}-)?$`)

// HarnessNames is the deterministic namespace projection. The optional hex
// session component separates concurrently planned harness infrastructure;
// names still confer no ownership or cleanup authority.
type HarnessNames struct {
	VPC                    string
	Router                 string
	NAT                    string
	IAPFirewall            string
	InternalFirewall       string
	NodeTag                string
	OperatorRole           string
	DestructiveRole        string
	OperatorSupportRole    string
	DestructiveSupportRole string
	SubnetUserRole         string
}

func ValidHarnessPrefix(prefix string) bool { return harnessPrefixPattern.MatchString(prefix) }

func NamesForHarnessPrefix(prefix string) (HarnessNames, error) {
	if !ValidHarnessPrefix(prefix) {
		return HarnessNames{}, ErrInvalidHarnessConfiguration
	}
	suffix := strings.TrimSuffix(strings.TrimPrefix(prefix, TestResourcePrefix), "-")
	if suffix != "" {
		suffix = "_" + suffix
	}
	return HarnessNames{VPC: prefix + "vpc", Router: prefix + "router", NAT: prefix + "nat", IAPFirewall: prefix + "iap-ssh",
		InternalFirewall: prefix + "internal", NodeTag: prefix + "node", OperatorRole: "ctrldbTestOperator" + suffix,
		DestructiveRole: "ctrldbTestDestructive" + suffix, OperatorSupportRole: "ctrldbTestOperatorSupport" + suffix,
		DestructiveSupportRole: "ctrldbTestDestructiveSupport" + suffix, SubnetUserRole: "ctrldbTestSubnetUser" + suffix}, nil
}

func (configuration HarnessConfiguration) Names() HarnessNames {
	names, _ := NamesForHarnessPrefix(configuration.namePrefix)
	return names
}

// IsPermanentHarnessFirewall recognizes names to protect from generic wipe.
// It must never be used as evidence that a resource belongs to a session.
func IsPermanentHarnessFirewall(name string) bool {
	for _, suffix := range []string{"iap-ssh", "internal"} {
		if strings.HasSuffix(name, suffix) && ValidHarnessPrefix(strings.TrimSuffix(name, suffix)) {
			return true
		}
	}
	return false
}
