// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"errors"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
)

var ErrBootstrapProviderLifecycleRejected = errors.New("gcp bootstrap provider lifecycle rejected")

// BootstrapProviderLifecycleOptions contains every provider dependency used
// by the implemented K1b/T1-T8 lifecycle. Terminal checks control state and
// provider quiescence; the coordinator owns generated documents, release, and
// the final audit receipt. Construction requires a concrete terminal boundary.
type BootstrapProviderLifecycleOptions struct {
	Envelope      control.BootstrapEnvelopeV2
	Configuration config.HarnessConfiguration
	Read          *ReadClient
	Network       *NetworkClient
	IAM           *IAMClient
	Run           *RunClient
	Storage       *StorageClient
	ControlStore  control.ControlStore
	Terminal      control.BootstrapLifecycleMutationPort
	Clock         func() time.Time
}

// NewBootstrapProviderLifecycle composes the provider ownership chain in
// dispatch order. Each layer handles only its sealed intent kinds and delegates
// every other method inward; callers cannot accidentally bypass a later layer
// by choosing a different wrapper order.
func NewBootstrapProviderLifecycle(options BootstrapProviderLifecycleOptions) (control.BootstrapLifecycleMutationPort, error) {
	if options.Read == nil || options.Network == nil || options.IAM == nil || options.Run == nil ||
		options.Storage == nil || options.ControlStore == nil || options.Terminal == nil || options.Clock == nil {
		return nil, bootstrapProviderLifecycleError("options")
	}
	t8, err := NewBootstrapT8LifecyclePort(BootstrapT8LifecyclePortOptions{
		Envelope: options.Envelope, Configuration: options.Configuration, Read: options.Read,
		Network: options.Network, IAM: options.IAM, Run: options.Run, Storage: options.Storage,
		ControlStore: options.ControlStore, Delegate: options.Terminal, Clock: options.Clock,
	})
	if err != nil {
		return nil, bootstrapProviderLifecycleError("T8")
	}
	wipe, err := NewBootstrapWipeLifecyclePort(BootstrapWipeLifecyclePortOptions{
		Envelope: options.Envelope, Configuration: options.Configuration, Run: options.Run,
		Storage: options.Storage, Delegate: t8, Clock: options.Clock,
	})
	if err != nil {
		return nil, bootstrapProviderLifecycleError("wipe")
	}
	storage, err := NewBootstrapStorageLifecyclePort(BootstrapStorageLifecyclePortOptions{
		Envelope: options.Envelope, Configuration: options.Configuration, Read: options.Read,
		Storage: options.Storage, ControlStore: options.ControlStore, Delegate: wipe, Clock: options.Clock,
	})
	if err != nil {
		return nil, bootstrapProviderLifecycleError("storage")
	}
	provider, err := NewBootstrapLifecyclePort(BootstrapLifecyclePortOptions{
		Envelope: options.Envelope, Configuration: options.Configuration, Read: options.Read,
		Network: options.Network, IAM: options.IAM, Delegate: storage, Clock: options.Clock,
	})
	if err != nil {
		return nil, bootstrapProviderLifecycleError("network and IAM")
	}
	return provider, nil
}

func bootstrapProviderLifecycleError(source string) error {
	return fmt.Errorf("%w: %s", ErrBootstrapProviderLifecycleRejected, source)
}
