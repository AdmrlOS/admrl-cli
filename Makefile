VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X github.com/qdynamicsco/admrl-cli/pkg/version.Version=$(VERSION) \
	-X github.com/qdynamicsco/admrl-cli/pkg/version.Commit=$(COMMIT) \
	-X github.com/qdynamicsco/admrl-cli/pkg/version.Date=$(DATE)

# admrl embeds the build tools' assembler (cmd/admrl-assemble) for
# linux/<its own GOARCH>; -tags admrl_assembler compiles the embed in.
ASSEMBLER := internal/build/assembler/admrl-assemble

.PHONY: build test vet dist clean assembler

# assembler builds $(ASSEMBLER).gz for linux/$(ARCH) (gzip -n: no name or
# time, so the same source gives the same bytes).
assembler:
	@mkdir -p $(dir $(ASSEMBLER))
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags '-s -w' -o $(ASSEMBLER) ./cmd/admrl-assemble
	gzip -9 -n -f $(ASSEMBLER)

build:
	$(MAKE) assembler ARCH=$$(go env GOARCH)
	CGO_ENABLED=0 go build -tags admrl_assembler -trimpath -ldflags '$(LDFLAGS)' -o bin/admrl ./cmd/admrl

test:
	go test -race ./...

vet:
	go vet ./...

dist:
	@for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "-> $$os/$$arch"; \
		$(MAKE) --no-print-directory assembler ARCH=$$arch || exit 1; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -tags admrl_assembler -trimpath -ldflags '$(LDFLAGS)' \
			-o dist/admrl-$$os-$$arch$$ext ./cmd/admrl || exit 1; \
	done
	go run ./internal/tools/distmeta -version '$(VERSION)' -date '$(DATE)' -assembler $(ASSEMBLER).gz dist

clean:
	rm -rf bin dist $(dir $(ASSEMBLER))
