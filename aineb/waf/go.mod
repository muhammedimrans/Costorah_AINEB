module github.com/costorah/aineb-waf

go 1.24.7

replace (
	golang.org/x/crypto => github.com/golang/crypto v0.36.0
	golang.org/x/mod => github.com/golang/mod v0.18.0
	golang.org/x/net => github.com/golang/net v0.37.0
	golang.org/x/sync => github.com/golang/sync v0.12.0
	golang.org/x/sys => github.com/golang/sys v0.31.0
	golang.org/x/text => github.com/golang/text v0.23.0
	golang.org/x/tools => github.com/golang/tools v0.22.0
	golang.org/x/xerrors => github.com/golang/xerrors v0.0.0-20240903120638-7835f813f4da
	google.golang.org/protobuf => github.com/protocolbuffers/protobuf-go v1.35.1
	rsc.io/binaryregexp => github.com/rsc/binaryregexp v0.2.0
)

require (
	github.com/corazawaf/coraza-coreruleset/v4 v4.24.0
	github.com/corazawaf/coraza/v3 v3.3.3
	github.com/jcchavezs/mergefs v0.1.0
)

require (
	github.com/corazawaf/libinjection-go v0.2.2 // indirect
	github.com/magefile/mage v1.17.0 // indirect
	github.com/petar-dambovaliev/aho-corasick v0.0.0-20240411101913-e07a1f0e8eb4 // indirect
	github.com/tidwall/gjson v1.18.0 // indirect
	github.com/tidwall/match v1.1.1 // indirect
	github.com/tidwall/pretty v1.2.1 // indirect
	github.com/valllabh/ocsf-schema-golang v1.0.3 // indirect
	golang.org/x/net v0.37.0 // indirect
	golang.org/x/sync v0.12.0 // indirect
	google.golang.org/protobuf v1.35.1 // indirect
	rsc.io/binaryregexp v0.2.0 // indirect
)
