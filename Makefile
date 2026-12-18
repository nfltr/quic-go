# Targets for this fork's CI runner (upstream quic-go has none).
.PHONY: test-race
# test-race: every package's tests, integration tests included, with the
# race detector.
test-race:
	GOWORK=off go test -race -timeout 60m ./...
