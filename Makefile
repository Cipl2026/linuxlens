.PHONY: build run linux
build:
	go build -trimpath -ldflags="-s -w" -o dist/linuxlens ./cmd/linuxlens
run:
	go run ./cmd/linuxlens
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/linuxlens-linux-amd64 ./cmd/linuxlens
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/linuxlens-linux-arm64 ./cmd/linuxlens
