# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Every image is pinned by digest, the one above (it reads this file) included.
# Scanners are pinned to releases at least two weeks old (a compromised scanner
# sees every image we run) and built from source: see tools/.
# Multi-arch: the build stages run on the build platform and Go cross-compiles
# for the target one (no emulation).

FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
RUN go build -trimpath -ldflags="-s -w" -o /out/paindash ./cmd/paindash

# syft and grype built from their pinned sources with our patched Go toolchain
# and dependency overrides (tools/*/go.mod), instead of the release binaries.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS scanners
ARG TARGETOS TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
WORKDIR /src/tools
COPY tools/ ./
RUN for t in syft grype; do \
      cd "/src/tools/$t" && \
      v=$(go list -m -f '{{.Version}}' "github.com/anchore/$t") && \
      go build -mod=readonly -trimpath -ldflags="-s -w -X main.version=$v" \
        -o "/out/$t" "github.com/anchore/$t/cmd/$t" || exit 1; \
    done
# ECR credential helper, so syft can pull from ECR with the pod's IAM role.
RUN cd /src/tools/ecr-login && \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/docker-credential-ecr-login \
      github.com/awslabs/amazon-ecr-credential-helper/ecr-login/cli/docker-credential-ecr-login

# Runtime: Chainguard static (Wolfi). No shell, no package manager, no libc: a
# CA bundle that follows Mozilla's (Debian stable's lags by a release), time
# zones and /tmp, enough for the four binaries, all static (CGO_ENABLED=0).
# Nothing is fetched or run at build time. The free image only comes as
# "latest": the digest audit re-pins it, which keeps the CA bundle current.
FROM cgr.dev/chainguard/static:latest@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80
COPY --from=scanners /out/syft /out/grype /out/docker-credential-ecr-login /usr/local/bin/
COPY --from=build /out/paindash /usr/local/bin/paindash
# The UID the chart and manifests run it as (the base's nonroot user is 65532).
USER 10001:10001
ENV GRYPE_DB_CACHE_DIR=/var/cache/paindash/grype \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/paindash"]
