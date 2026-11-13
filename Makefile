VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X github.com/qdynamicsco/admrl-cli/pkg/version.Version=$(VERSION) \
	-X github.com/qdynamicsco/admrl-cli/pkg/version.Commit=$(COMMIT) \
	-X github.com/qdynamicsco/admrl-cli/pkg/version.Date=$(DATE)

.PHONY: build test vet dist clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/admrl ./cmd/admrl

test:
	go test -race ./...

vet:
	go vet ./...

dist:
	@for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "-> $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags '$(LDFLAGS)' \
			-o dist/admrl-$$os-$$arch$$ext ./cmd/admrl || exit 1; \
	done

clean:
	rm -rf bin dist
