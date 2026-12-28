# SPDX-License-Identifier: Apache-2.0
# Multi-stage LockPin build: embedded Vite/React/Mantine SPA + Go binary on distroless glibc

FROM node:24-slim AS ui-build
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run typecheck && npm run build

FROM golang:1.24-bookworm AS go-build
WORKDIR /src
ARG TARGETARCH
COPY go.mod go.sum ./
COPY . .
COPY --from=ui-build /src/internal/web/dist ./internal/web/dist
# Build Postgres-only static binary when DECENTDB_LIB is omitted, or full binary
# with libdecentdb.so mounted/copied into /usr/lib during release CI builds.
ARG BUILD_TAGS=nodecentdb
ARG CGO_ENABLED=0
RUN CGO_ENABLED=${CGO_ENABLED} go build -tags "${BUILD_TAGS}" -trimpath -ldflags="-s -w" -o /out/lockpin ./cmd/lockpin

FROM gcr.io/distroless/base-debian12:nonroot
COPY --from=go-build /out/lockpin /usr/local/bin/lockpin
COPY --from=go-build /src/THIRD_PARTY_NOTICES /usr/share/doc/lockpin/THIRD_PARTY_NOTICES
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/lockpin", "serve"]
