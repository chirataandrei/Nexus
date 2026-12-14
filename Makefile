.PHONY: build run test test-all test-race test-mcp bench demo vet fmt agentctl

build:
	go build -o bin/nexus-gateway ./cmd/nexus-gateway

agentctl:
	go build -o bin/nexus-agentctl ./cmd/nexus-agentctl

run: build
	./bin/nexus-gateway -config configs/config.json

# test runs the gateway's tests (tests/).
test:
	go test ./... -v

# test-all also runs the client SDK's tests (sdk/tests, a separate Go
# module), using go.work to resolve both from a single place.
test-all:
	go test ./... ./sdk/... -v

vet:
	go vet ./... ./sdk/...

fmt:
	gofmt -l .

# test-mcp runs the official MCP Go SDK client and server through the real
# gateway binary (separate module, needs Go 1.25+).
test-mcp:
	cd tests/mcp-e2e && GOWORK=off go test -count=1 -timeout 120s ./...

# test-race runs everything under the Go race detector (what CI runs).
test-race:
	go test -race -count=1 ./... ./sdk/...

# bench measures the latency/throughput the gateway adds over a direct
# call to a local fake upstream.
bench:
	go run ./cmd/nexus-bench -c 50 -d 10s

# demo opens the story of a hijacked agent, with and without Nexus, in the
# browser.
demo:
	go run ./cmd/nexus-demo
