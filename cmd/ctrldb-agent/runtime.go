// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func runRuntimeTransfer(parent context.Context, args []string, input io.ReadCloser, output, diagnostics io.Writer) int {
	fail := func() int {
		_, _ = fmt.Fprintln(diagnostics, "runtime transfer refused or incomplete; preserve records and investigate")
		return 1
	}
	if len(args) == 0 || (args[0] != "stage-runtime" && args[0] != "verify-runtime") || parent == nil || parent.Err() != nil || input == nil || output == nil {
		return fail()
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stack := flags.String("stack", "", "original installed stack")
	requestPin := flags.String("request-sha256", "", "independently reviewed request digest")
	receiptPin := flags.String("receipt-sha256", "", "original staging receipt digest")
	readbackUntil := flags.String("readback-expires-at", "", "fresh read-only verification deadline (RFC 3339 UTC)")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return fail()
	}
	pin, err := hex.DecodeString(*requestPin)
	if err != nil || len(pin) != 32 || hex.EncodeToString(pin) != *requestPin {
		return fail()
	}
	if args[0] == "stage-runtime" && (*receiptPin != "" || *readbackUntil != "") {
		return fail()
	}
	// A readback deadline lets a read-only verification run after the transfer
	// authorization expired; the original request must still have been valid
	// when its receipt was recorded (checked by VerifyStagedRuntimeUntil).
	var readback time.Time
	if *readbackUntil != "" {
		parsed, err := time.Parse(time.RFC3339, *readbackUntil)
		if err != nil || parsed.Format(time.RFC3339) != *readbackUntil || parsed.Location() != time.UTC {
			return fail()
		}
		readback = parsed
	}
	if args[0] == "verify-runtime" {
		pin, err = hex.DecodeString(*receiptPin)
		if err != nil || len(pin) != 32 || hex.EncodeToString(pin) != *receiptPin {
			return fail()
		}
	}
	key, err := base64.StdEncoding.Strict().DecodeString(releaseKeyBase64)
	if err != nil || len(key) == 0 || releaseVersion == "" || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return fail()
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = input.Close() })
	defer stop()
	reader := bufio.NewReaderSize(input, 8192)
	line, err := reader.ReadSlice('\n')
	var request hostoperation.RuntimeTransferRequest
	if err != nil || json.Unmarshal(line, &request) != nil {
		return fail()
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(line, append(canonical, '\n')) || request.Stack != *stack || request.SHA256() != *requestPin || (readback.IsZero() && !request.ValidAt(time.Now().UTC())) {
		return fail()
	}
	deadline := request.ExpiresAt
	if !readback.IsZero() {
		deadline = readback
	}
	ctx, bound := context.WithDeadline(ctx, deadline)
	defer bound()
	stopBound := context.AfterFunc(ctx, func() { _ = input.Close() })
	defer stopBound()
	root, err := os.OpenRoot(*stack)
	if err != nil {
		return fail()
	}
	defer func() { _ = root.Close() }()
	var result hostoperation.RuntimeTransferReceipt
	if args[0] == "stage-runtime" {
		result, err = hostoperation.StageRuntime(ctx, root, request, reader, key, releaseVersion)
	} else {
		receiptLine, readErr := reader.ReadSlice('\n')
		var receipt hostoperation.RuntimeTransferReceipt
		if readErr != nil || json.Unmarshal(receiptLine, &receipt) != nil {
			return fail()
		}
		encoded, encodeErr := json.Marshal(receipt)
		if encodeErr != nil || !bytes.Equal(receiptLine, append(encoded, '\n')) || runtimeReceiptHash(encoded) != *receiptPin {
			return fail()
		}
		if _, readErr := reader.ReadByte(); readErr != io.EOF {
			return fail()
		}
		if readback.IsZero() {
			result, err = hostoperation.VerifyStagedRuntime(ctx, root, request, receipt, key, releaseVersion)
		} else {
			result, err = hostoperation.VerifyStagedRuntimeUntil(ctx, root, request, receipt, key, releaseVersion, readback)
		}
	}
	if err != nil || ctx.Err() != nil || json.NewEncoder(output).Encode(result) != nil {
		return fail()
	}
	return 0
}

func runtimeReceiptHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
