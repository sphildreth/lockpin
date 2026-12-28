.PHONY: ui-build build build-postgres-only notices verify-foss test vet prechecks prechecks-quick clean

ui-build:
	cd ui && npm run typecheck && npm run build

notices:
	chmod +x scripts/generate-notices.sh && ./scripts/generate-notices.sh

verify-foss: notices

build: ui-build
	go build -o bin/lockpin ./cmd/lockpin

build-postgres-only: ui-build
	CGO_ENABLED=0 go build -tags nodecentdb -o bin/lockpin-postgres ./cmd/lockpin

test:
	go test -race ./...

vet:
	go vet ./...

prechecks:
	python3 scripts/do-prechecks.py

prechecks-quick:
	python3 scripts/do-prechecks.py --quick

clean:
	rm -rf bin/ ui/dist/
