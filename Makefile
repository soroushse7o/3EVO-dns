BINARY_NAME := devdns
DIST_DIR := dist

.PHONY: test vet fmt build build-linux build-all clean

test:
	go test -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -w *.go tools/*/main.go

build:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/devdns-windows-amd64.exe .
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/devdns-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/devdns-linux-arm64 .

build-linux:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/devdns-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/devdns-linux-arm64 .

build-all: build

clean:
	rm -f $(DIST_DIR)/devdns-* devdns.exe