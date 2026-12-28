.PHONY: build build-postgres-only test vet clean

build:
	go build -o bin/lockpin ./cmd/lockpin

build-postgres-only:
	CGO_ENABLED=0 go build -tags nodecentdb -o bin/lockpin-postgres ./cmd/lockpin

test:
	go test -race ./...

vet:
	go vet ./...

clean:
	rm -rf bin/ ui/dist/
