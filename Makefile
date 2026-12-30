DECENTDB_LIB_DIR ?= $(if $(wildcard ../decentdb/target/release/libdecentdb.so),$(abspath ../decentdb/target/release))
DECENTDB_CGO_ENV := $(if $(DECENTDB_LIB_DIR),$(if $(strip $(CGO_LDFLAGS)),,CGO_LDFLAGS="-L$(DECENTDB_LIB_DIR) -Wl,-rpath,$(DECENTDB_LIB_DIR)") LD_LIBRARY_PATH="$(DECENTDB_LIB_DIR)$(if $(LD_LIBRARY_PATH),:$(LD_LIBRARY_PATH),)")

.PHONY: ui-build build build-postgres-only notices verify-foss test vet prechecks prechecks-quick docs-serve docs-build clean

ui-build:
	cd ui && npm run typecheck && npm run build

notices:
	chmod +x scripts/generate-notices.sh && ./scripts/generate-notices.sh

verify-foss: notices

build: ui-build
	$(DECENTDB_CGO_ENV) go build -o bin/lockpin ./cmd/lockpin

build-postgres-only: ui-build
	CGO_ENABLED=0 go build -tags nodecentdb -o bin/lockpin-postgres ./cmd/lockpin

test:
	$(DECENTDB_CGO_ENV) go test -race ./...

vet:
	go vet ./...

prechecks:
	python3 scripts/do-prechecks.py

prechecks-quick:
	python3 scripts/do-prechecks.py --quick

clean:
	rm -rf bin/ ui/dist/

docs-serve:
	cd docs && hugo server --buildDrafts --disableFastRender

docs-build:
	cd docs && hugo --gc --minify
