# p2plink - build, test, cross-compile.
#
# All targets are phony except the binaries under dist/.

BINARY      := p2plink
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS     := -s -w -X main.version=$(VERSION)
GOFILES     := $(shell find . -name '*.go' -not -path './dist/*')

.PHONY: all build test race vet fmt cover linux deploy clean

all: build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY) ./cmd/p2plink

test:
	go test ./...

race:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w $(GOFILES)

cover:
	go test -coverprofile=dist/cover.out ./...
	go tool cover -func=dist/cover.out | tail -n 1

# Cross-compile for the deployed host (OCI Ampere: linux/arm64).
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
	go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/p2plink

clean:
	rm -rf dist
