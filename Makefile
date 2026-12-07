.PHONY: build snapshot release clean generate test vet lint fmt fmt_check vuln tidy

export PATH := $(shell go env GOPATH)/bin:$(PATH)

ifneq (,$(wildcard ./.env))
    include .env
    export
endif

BINARY_NAME=ennote
PACKAGE=github.com/ennote-io/ennote-cli/internal/config

build: generate
	go build -ldflags="\
		-s -w \
		-X '$(PACKAGE).BackendURL=$(BACKEND_URL)' \
		-X '$(PACKAGE).AuthURL=$(AUTH_URL)' \
		-X '$(PACKAGE).RedirectURI=http://127.0.0.1:8888/callback'" \
		-o bin/$(BINARY_NAME) cmd/ennote/main.go

snapshot: generate
	goreleaser release --snapshot --clean --skip=sign

release:
	goreleaser release --clean

clean:
	rm -rf bin/ dist/

generate:
	protoc --go_out=. \
	       --go_opt=module=github.com/ennote-io/ennote-cli \
	       --go-grpc_out=. --go-grpc_opt=module=github.com/ennote-io/ennote-cli \
	       api/proto/cli/v1/cli.proto

test:
	go test -race -coverprofile=coverage.txt -covermode=atomic ./...

vet:
	go vet ./...

lint:
	golangci-lint run

fmt:
	go fmt ./...

fmt_check:
	@files=$$(find . -path ./vendor -prune -o -name '*.go' -exec gofmt -l -e {} +); \
	if [ -n "$$files" ]; then \
		echo "gofmt check failed; these files need formatting:"; \
		echo "$$files"; \
		exit 1; \
	fi

vuln:
	govulncheck ./...

tidy:
	go mod tidy
