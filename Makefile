# Common tasks. On Windows without make, run the `go ...` commands directly
# (see "Build and test" in the README).

BIN     := bin/packet-analyzer
PKG     := ./cmd/packet-analyzer
IFACE   ?= eth0
PYTHON  ?= python3

.PHONY: all build build-linux test race vet fmt check demo live testdata clean

all: check build

build:            ## Build for the current OS
	go build -o $(BIN) $(PKG)

build-linux:      ## Cross-compile a static Linux binary (e.g. from Windows for WSL)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(BIN)-linux $(PKG)

test:             ## Run the unit tests
	go test ./...

race:             ## Run the tests with the race detector (needs cgo)
	go test -race ./...

vet:              ## Static analysis
	go vet ./...

fmt:              ## Format the code
	gofmt -w cmd internal

check:            ## What CI runs: formatting, vet and tests
	@test -z "$$(gofmt -l cmd internal)" || (echo "run 'make fmt':"; gofmt -l cmd internal; exit 1)
	go vet ./...
	go test ./...

demo: build       ## Decode the sample capture
	$(BIN) -r testdata/sample.pcap

live: build       ## Live capture on $(IFACE) (Linux, needs root)
	sudo $(BIN) -i $(IFACE)

testdata:         ## Regenerate testdata/ with Scapy (pip install scapy)
	$(PYTHON) scripts/gen_testdata.py
	go test ./internal/pipeline -run Golden -update

clean:
	rm -rf bin
