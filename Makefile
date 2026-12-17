VERSION ?= 1.0.0
LDFLAGS := -s -w -X main.Version=$(VERSION)
DIST_DIR := dist/bin

.PHONY: all build-controller build-relay build-agent build-linux-all test clean

all: build-controller build-relay build-agent

build-controller:
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns-controller ./cmd/controller

build-relay:
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns-relay ./cmd/relay

build-agent:
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns ./cmd/agent

build-linux-all:
	@mkdir -p $(DIST_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns-controller-linux-amd64 ./cmd/controller
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns-controller-linux-arm64 ./cmd/controller
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns-relay-linux-amd64 ./cmd/relay
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns-relay-linux-arm64 ./cmd/relay
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns-linux-amd64 ./cmd/agent
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pns-linux-arm64 ./cmd/agent
	cd $(DIST_DIR) && sha256sum pns-* > SHA256SUMS

test:
	go test -v ./internal/... ./tests/go/...

clean:
	rm -rf $(DIST_DIR)
