BINARY := manifesto
BIN_DIR := bin

VERSION ?= dev

.PHONY: all build test vet fmt fmt-check clean install hooks

all: fmt-check vet test build

build:
	go build -o $(BIN_DIR)/$(BINARY) ./cmd/manifesto

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

fmt-check:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt needed on:"; echo "$$unformatted"; exit 1; \
	fi

# Rejects non-Conventional-Commit subjects locally; CI checks them too.
hooks:
	git config core.hooksPath .githooks

install:
	go install ./cmd/manifesto

clean:
	rm -rf $(BIN_DIR)
