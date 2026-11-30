# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

# Both stages are immutable. Tags document the source release; resolution is
# pinned by the manifest digest. The build stage cannot modify module files.
# golang:1.27.3-bookworm
FROM golang:1.27.3-bookworm@sha256:972b4110ba0f47539a975c31e52c64765e1ff19f2d74469ae4a595c6676e80a5 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOWORK=off GOFLAGS=-mod=readonly GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY internal ./internal
COPY cmd/ctrldb-wipe ./cmd/ctrldb-wipe
RUN go build -trimpath -ldflags='-s -w -buildid=' -o /out/ctrldb-wipe ./cmd/ctrldb-wipe

# The runtime is a static, shell-less base with CA certificates and the
# fixed non-root user. The wipe reaches Google only through official Go
# clients acting as the job's attached service account; no Google Cloud CLI,
# SDK configuration or writable work directory exists in the image.
# gcr.io/distroless/static-debian12:nonroot
FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build --chown=0:0 --chmod=0555 /out/ctrldb-wipe /ctrldb-wipe
USER 65532:65532
# Cloud Run supplies the complete fixed argv. The image has no default project,
# account, resource, or writable record location.
ENTRYPOINT ["/ctrldb-wipe"]
CMD []
