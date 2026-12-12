# syntax=docker/dockerfile:1
FROM golang:1.26.12-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ephemshare ./cmd/ephemshare \
 && mkdir /out/data

# Distroless: no shell or package manager, runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot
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
