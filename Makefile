BINARY := netsurvey
LDFLAGS := -s -w
GOFLAGS := -trimpath

.PHONY: build test vet clean cross oui-fetch

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/netsurvey

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY) dist/*

# Cross-compile for every box in the lab.
cross:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 ./cmd/netsurvey
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 ./cmd/netsurvey
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm GOARM=7 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-armv7 ./cmd/netsurvey
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64 ./cmd/netsurvey
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-windows-amd64.exe ./cmd/netsurvey

# Refresh the embedded OUI vendor database from Wireshark.
oui-fetch:
	curl -sL "https://www.wireshark.org/download/automated/data/manuf.gz" -o internal/oui/data/oui.txt.gz
	gunzip -t internal/oui/data/oui.txt.gz
