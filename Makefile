VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)
GOEXE := $(shell go env GOEXE)

.PHONY: build app test vet fmt snapshot clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o vpnsplit$(GOEXE) ./cmd/vpnsplit

# macOS application bundle with the logo. The CLI binary stays vpnsplit.
app: build
	sh scripts/pack-macos-app.sh darwin_$(shell go env GOARCH) vpnsplit $(VERSION)
	rm -rf vpnsplit.app
	cp -R packaging/out/darwin_$(shell go env GOARCH)/vpnsplit.app vpnsplit.app

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

# builds every OS/arch exactly like a release, without publishing (needs goreleaser)
snapshot:
	goreleaser release --snapshot --clean

clean:
	rm -rf vpnsplit vpnsplit.exe vpnsplit.app dist packaging/out
