module github.com/sphildreth/lockpin

go 1.27.2

require (
	github.com/jackc/pgx/v5 v5.7.2
	github.com/sphildreth/decentdb/bindings/go/decentdb-go v0.0.0
	golang.org/x/crypto v0.36.0
	golang.org/x/text v0.23.0
	gopkg.in/yaml.v3 v3.0.1
)

replace github.com/sphildreth/decentdb/bindings/go/decentdb-go => ../decentdb/bindings/go/decentdb-go

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/rogpeppe/go-internal v1.16.0 // indirect
	golang.org/x/sync v0.12.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
