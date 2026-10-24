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

# The runtime retains only the pinned Google Cloud CLI 560.0.0 line required
# by the sealed provider adapter plus the statically linked wipe executable.
# gcr.io/google.com/cloudsdktool/google-cloud-cli:560.0.0-slim
FROM gcr.io/google.com/cloudsdktool/google-cloud-cli@sha256:b4f55b0bd9cdab099c63277e3e76eabd2afa7c1267f579355fed91c009bdfed5
RUN mkdir -p /var/ctrldb-wipe/gcloud \
	&& chown -R 65532:65532 /var/ctrldb-wipe \
	&& chmod 0700 /var/ctrldb-wipe /var/ctrldb-wipe/gcloud
COPY --from=build --chown=0:0 --chmod=0555 /out/ctrldb-wipe /ctrldb-wipe
USER 65532:65532
ENV HOME=/var/ctrldb-wipe \
    CLOUDSDK_CONFIG=/var/ctrldb-wipe/gcloud \
    CLOUDSDK_CORE_DISABLE_PROMPTS=1 \
    CLOUDSDK_CORE_DISABLE_USAGE_REPORTING=1
# Cloud Run supplies the complete fixed argv. The image has no default project,
# account, resource, or writable record location.
ENTRYPOINT ["/ctrldb-wipe"]
CMD []
