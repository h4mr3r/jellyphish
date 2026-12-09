# JellyPhish developer / CI targets.
# The `ci` target is what continuous integration runs; you can run it locally too.

GO      ?= go
BINARY  ?= jellyphish

.PHONY: ci build binary vet fmt-check test clean

## ci: the full gate — formatting, vet, build, and tests.
ci: fmt-check vet build test
	@echo "CI checks passed."

## build: compile all packages.
build:
	$(GO) build ./...

## binary: build the runnable server binary.
binary:
	$(GO) build -o $(BINARY) .

## vet: run go vet across all packages.
vet:
	$(GO) vet ./...

## fmt-check: fail if any Go file is not gofmt-formatted.
fmt-check:
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "The following files are not gofmt-formatted:"; \
		echo "$$unformatted"; \
		echo "Run: gofmt -w ."; \
		exit 1; \
	fi; \
	echo "gofmt: clean"

## test: run the full Go test suite.
test:
	$(GO) test ./...

## clean: remove build artifacts.
clean:
	rm -f $(BINARY)
