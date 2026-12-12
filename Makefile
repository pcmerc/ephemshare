VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build dev test test-db lint vuln docker

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ephemshare ./cmd/ephemshare

# Local development: in-memory store, plain HTTP, admin "admin" bootstrapped.
dev:
	EPHEMSHARE_DB_DRIVER=memory EPHEMSHARE_INSECURE_COOKIES=true EPHEMSHARE_BOOTSTRAP_ADMIN=admin \
	EPHEMSHARE_LISTEN=127.0.0.1:8080 go run ./cmd/ephemshare serve

test:
	go test -race ./...

# Needs running databases: docker compose -f deploy/test-services.yml up -d
test-db:
	EPHEMSHARE_TEST_POSTGRES_DSN="$${EPHEMSHARE_TEST_POSTGRES_DSN:-postgres://ephemshare:ephemshare@127.0.0.1:5432/ephemshare?sslmode=disable}" \
	EPHEMSHARE_TEST_MYSQL_DSN="$${EPHEMSHARE_TEST_MYSQL_DSN:-ephemshare:ephemshare@tcp(127.0.0.1:3306)/ephemshare}" \
	EPHEMSHARE_TEST_REDIS_URL="$${EPHEMSHARE_TEST_REDIS_URL:-redis://127.0.0.1:6379/0}" \
	go test -race -count=1 ./internal/store/

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)
	go vet ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

docker:
	docker build --build-arg VERSION=$(VERSION) -t ephemshare:$(VERSION) .
