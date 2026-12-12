# syntax=docker/dockerfile:1
# The build stage always runs on the builder's native platform and Go
# cross-compiles for the target (CGO is off: the SQLite driver is pure Go),
# so multi-platform builds need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ephemshare ./cmd/ephemshare \
 && mkdir /out/data

# Distroless: no shell or package manager, runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/ephemshare /usr/local/bin/ephemshare
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV EPHEMSHARE_LISTEN=:8080 \
    EPHEMSHARE_DB_DRIVER=sqlite \
    EPHEMSHARE_DB_DSN=/data/ephemshare.db
USER nonroot:nonroot
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/usr/local/bin/ephemshare", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/ephemshare"]
CMD ["serve"]
