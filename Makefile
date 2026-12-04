SHELL=/usr/bin/env bash

unexport GOFLAGS

GOCC ?= go
# The release image is Ubuntu 20.04. Keep the binary static so it does not
# require the build host's newer glibc.
export CGO_ENABLED ?= 0

CURRENT_BUILD := $(shell echo $$(( $$(date +%s) / 3600 )) )
CURRENT_TAG := $(shell git describe --tags --abbrev=0 --first-parent 2>/dev/null)
CURRENT_TAG := $(if $(CURRENT_TAG),$(CURRENT_TAG),v0.1)
CURRENT_VERSION := $(patsubst v%,%,$(CURRENT_TAG))
CURRENT_COMMIT := $(subst -,.,$(shell git describe --always --match=NeVeRmAtCh --dirty 2>/dev/null || git rev-parse --short HEAD 2>/dev/null))
VERSION ?= $(CURRENT_VERSION)
DIST_DIR ?= ./dist
RELEASE_VERSION := $(patsubst v%,%,$(VERSION))

ldflags=-X=pnet/build.CurrentCommit=$(CURRENT_COMMIT)
ldflags+=-X=pnet/build.CurrentVersion=$(VERSION)
ldflags+=-X=pnet/build.CurrentBuild=$(CURRENT_BUILD)

ifneq ($(strip $(LDFLAGS)),)
	ldflags+=-extldflags=$(LDFLAGS)
endif

GOFLAGS+=-ldflags="-s -w $(ldflags)"

pnet:
	mkdir -p ./bin
	rm -f ./bin/pnet
	go mod tidy
	$(GOCC) build $(GOFLAGS) -o ./bin/pnet .
.PHONY: pnet

pnet-mac:
	mkdir -p ./bin
	rm -f ./bin/pnet.mac
	go mod tidy
	GOARCH=amd64 GOOS=darwin $(GOCC) build $(GOFLAGS) -o ./bin/pnet.mac .
.PHONY: pnet-mac

pnet-win:
	mkdir -p ./bin
	rm -f ./bin/pnet.exe
	go mod tidy
	GOARCH=amd64 GOOS=windows $(GOCC) build $(GOFLAGS) -o ./bin/pnet.exe .
.PHONY: pnet-win

docker-pnet: pnet
	./docker/pnet/build.docker.sh
.PHONY: docker-pnet

dist-clean:
	rm -rf $(DIST_DIR)
.PHONY: dist-clean

dist: dist-clean pnet pnet-mac pnet-win
	mkdir -p $(DIST_DIR)/pnet_$(RELEASE_VERSION)_linux_amd64
	cp ./bin/pnet $(DIST_DIR)/pnet_$(RELEASE_VERSION)_linux_amd64/pnet
	tar -C $(DIST_DIR) -czf $(DIST_DIR)/pnet_$(RELEASE_VERSION)_linux_amd64.tar.gz pnet_$(RELEASE_VERSION)_linux_amd64
	rm -rf $(DIST_DIR)/pnet_$(RELEASE_VERSION)_linux_amd64
	mkdir -p $(DIST_DIR)/pnet_$(RELEASE_VERSION)_darwin_amd64
	cp ./bin/pnet.mac $(DIST_DIR)/pnet_$(RELEASE_VERSION)_darwin_amd64/pnet
	tar -C $(DIST_DIR) -czf $(DIST_DIR)/pnet_$(RELEASE_VERSION)_darwin_amd64.tar.gz pnet_$(RELEASE_VERSION)_darwin_amd64
	rm -rf $(DIST_DIR)/pnet_$(RELEASE_VERSION)_darwin_amd64
	mkdir -p $(DIST_DIR)/pnet_$(RELEASE_VERSION)_windows_amd64
	cp ./bin/pnet.exe $(DIST_DIR)/pnet_$(RELEASE_VERSION)_windows_amd64/pnet.exe
	cd $(DIST_DIR) && zip -qr pnet_$(RELEASE_VERSION)_windows_amd64.zip pnet_$(RELEASE_VERSION)_windows_amd64
	rm -rf $(DIST_DIR)/pnet_$(RELEASE_VERSION)_windows_amd64
.PHONY: dist

release:
	./script/release.sh
.PHONY: release

test:
	$(GOCC) test ./...
.PHONY: test

e2e:
	$(GOCC) test -tags e2e ./service
.PHONY: e2e

vpn-docker-test: pnet
	./test/pnet-vpn-docker/run-docker-test.sh
.PHONY: vpn-docker-test

ai-guide:
	./script/gen-ai-guide.sh
.PHONY: ai-guide
