// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type hostExecutorFlags struct{ bootstrap, bootstrapPin, archive, key, keyPin string }

func (f *hostExecutorFlags) register(set *flag.FlagSet) {
	set.StringVar(&f.bootstrap, "host-bootstrap", "", "pinned Linux host installer file")
	set.StringVar(&f.bootstrapPin, "host-bootstrap-sha256", "", "installer SHA256 from independently trusted release metadata")
	set.StringVar(&f.archive, "host-release", "", "signed uncompressed host release archive")
	set.StringVar(&f.key, "host-release-key", "", "independently trusted release public key file")
	set.StringVar(&f.keyPin, "host-release-key-sha256", "", "public key SHA256 from independently trusted release metadata")
}

func (f hostExecutorFlags) review(ctx context.Context) (*provision.HostExecutorReview, error) {
	if f == (hostExecutorFlags{}) {
		return nil, nil
	}
	if f.bootstrap == "" || f.bootstrapPin == "" || f.archive == "" || f.key == "" || f.keyPin == "" {
		return nil, errors.New("all five host release flags are required together")
	}
	executable, err := readHostExecutorFile(f.bootstrap, 128<<20)
	if err != nil {
		return nil, err
	}
	archive, err := readHostExecutorFile(f.archive, 129<<20)
	if err != nil {
		return nil, err
	}
	key, err := readHostExecutorFile(f.key, 4096)
	if err != nil {
		return nil, err
	}
	review, err := provision.ReviewHostExecutor(ctx, executable, archive, key, f.bootstrapPin, f.keyPin)
	if err != nil {
		return nil, err
	}
	return &review, nil
}

func readHostExecutorFile(path string, limit int64) (data []byte, err error) {
	failure := errors.New("host release input must be a readable regular file within its size limit")
	file, err := os.Open(path)
	if err != nil {
		return nil, failure
	}
	defer func() {
		if file.Close() != nil {
			data, err = nil, failure
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, failure
	}
	data, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, failure
	}
	return data, nil
}
