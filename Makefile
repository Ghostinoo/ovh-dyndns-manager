SHELL := /bin/sh

BINARY ?= bin/dynhost
IMAGE ?= ovh-dyndns-manager:local
BASE_IMAGE ?= golang:1.26-alpine
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

.PHONY: build test test-race vet docker-build clean

build:
	@mkdir -p $(dir $(BINARY))
	CGO_ENABLED=0 go build -trimpath -tags netgo,osusergo -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/dynhost

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

docker-build:
	docker build \
		--build-arg BASE_IMAGE="$(BASE_IMAGE)" \
		--build-arg VERSION="$(VERSION)" \
		--build-arg COMMIT="$(COMMIT)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		-t "$(IMAGE)" .

clean:
	rm -rf bin coverage.out
