// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package hostlayout defines the path contract shared by bootstrap and containers.
package hostlayout

import (
	"errors"
	"path"
	"regexp"
)

var stackName = regexp.MustCompile(`^ctrldb(?:-[a-z0-9][a-z0-9-]{0,39})?$`)
var directoryName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type Layout struct{ stack, mount string }

func ValidStackName(name string) bool { return stackName.MatchString(name) }

// New admits only canonical immediate children of the supported host roots.
// Existence, ownership, and disk identity must still be proven before any write
// or mount: syntactic validation never authorizes reuse of existing directories.
func New(stack, mount string) (Layout, error) {
	if path.Clean(stack) != stack || path.Dir(stack) != "/opt" || !ValidStackName(path.Base(stack)) {
		return Layout{}, errors.New("unsupported stack directory")
	}
	parent := path.Dir(mount)
	if path.Clean(mount) != mount || (parent != "/srv" && parent != "/mnt" && parent != "/var/lib") || !directoryName.MatchString(path.Base(mount)) {
		return Layout{}, errors.New("unsupported data mount directory")
	}
	return Layout{stack: stack, mount: mount}, nil
}
func (l Layout) Valid() bool                { _, err := New(l.stack, l.mount); return err == nil }
func (l Layout) StackDirectory() string     { return l.stack }
func (l Layout) StackName() string          { return path.Base(l.stack) }
func (l Layout) DataMount() string          { return l.mount }
func (l Layout) MongoDataDirectory() string { return path.Join(l.mount, "mongod") }
