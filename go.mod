module github.com/killmonday/fscanx

go 1.20

require (
	github.com/C-Sto/goWMIExec v0.0.1-deva.0.20210704154847-b8ebd6464a06
	github.com/PuerkitoBio/goquery v1.8.0
	github.com/chainreactors/logs v0.0.0-20250312104344-9f30fa69d3c9
	github.com/chainreactors/utils v0.0.0-20250831165528-f06246b0f311
	github.com/chainreactors/words v0.0.0-20241002061906-25d8893158d9
	github.com/denisenkom/go-mssqldb v0.12.2
	github.com/dlclark/regexp2 v1.11.5
	github.com/facebookincubator/nvdtools v0.1.5
	github.com/fatih/color v1.13.0
	github.com/go-rod/rod v0.116.0 // 锁定：v0.116.1 起 go directive 1.21，本仓冻结 go1.20（模块 16 决策，勿误升级）
	github.com/go-sql-driver/mysql v1.6.0
	github.com/google/cel-go v0.13.0
	github.com/hashicorp/go-multierror v1.1.1
	github.com/hirochachacha/go-smb2 v1.1.0
	github.com/huin/asn1ber v0.0.0-20120622192748-af09f62e6358
	github.com/icodeface/tls v0.0.0-20190904083142-17aec93c60e5
	github.com/invopop/jsonschema v0.13.0
	github.com/jessevdk/go-flags v1.6.1
	github.com/juju/ratelimit v1.0.2
	github.com/lcvvvv/stdio v0.1.2
	github.com/lib/pq v1.10.6
	github.com/lunixbochs/struc v0.0.0-20200707160740-784aaebc1d40
	github.com/miekg/dns v1.1.50
	github.com/mozillazg/go-pinyin v0.21.0
	github.com/pkg/errors v0.9.1
	github.com/projectdiscovery/fdmax v0.0.4
	github.com/remeh/sizedwaitgroup v1.0.0
	github.com/satori/go.uuid v1.2.0
	github.com/sijms/go-ora/v2 v2.5.3
	github.com/stretchr/testify v1.9.0
	golang.org/x/crypto v0.22.0
	golang.org/x/net v0.24.0
	golang.org/x/term v0.19.0
	golang.org/x/text v0.14.0
	google.golang.org/genproto v0.0.0-20221027153422-115e99e71e1c
	google.golang.org/protobuf v1.28.1
	gopkg.in/yaml.v2 v2.4.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/andybalholm/cascadia v1.3.1 // indirect
	github.com/google/go-cmp v0.5.9 // indirect
	github.com/ysmood/fetchup v0.2.3 // indirect
	github.com/ysmood/goob v0.4.0 // indirect
	github.com/ysmood/got v0.34.1 // indirect
	github.com/ysmood/gson v0.7.3 // indirect
	github.com/ysmood/leakless v0.8.0 // indirect
)

require (
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/hashicorp/golang-lru/v2 v2.0.7 // indirect
	github.com/ncruces/go-strftime v0.1.9 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	modernc.org/gc/v3 v3.0.0-20240107210532-573471604cb6 // indirect
	modernc.org/libc v1.49.3 // indirect
	modernc.org/mathutil v1.6.0 // indirect
	modernc.org/memory v1.8.0 // indirect
	modernc.org/sqlite v1.29.10
	modernc.org/strutil v1.2.0 // indirect
	modernc.org/token v1.1.0 // indirect
)

require (
	github.com/alitto/pond v1.9.2
	github.com/antlr/antlr4/runtime/Go/antlr v1.4.10 // indirect
	github.com/bahlo/generic-list-go v0.2.0 // indirect
	github.com/bits-and-blooms/bitset v1.24.3 // indirect
	github.com/bits-and-blooms/bloom/v3 v3.7.1
	github.com/buger/jsonparser v1.1.1 // indirect
	github.com/chainreactors/files v0.0.0-20231102192550-a652458cee26 // indirect
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/geoffgarside/ber v1.1.0 // indirect
	github.com/go-dedup/megophone v0.0.0-20170830025436-f01be21026f5 // indirect
	github.com/go-dedup/simhash v0.0.0-20170904020510-9ecaca7b509c // indirect
	github.com/go-dedup/text v0.0.0-20170907015346-8bb1b95e3cb7 // indirect
	github.com/golang-sql/civil v0.0.0-20190719163853-cb61b32ac6fe // indirect
	github.com/golang-sql/sqlexp v0.1.0 // indirect
	github.com/hashicorp/errwrap v1.0.0 // indirect
	github.com/mailru/easyjson v0.7.7 // indirect
	github.com/mattn/go-colorable v0.1.12 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/stoewer/go-strcase v1.2.0 // indirect
	github.com/twmb/murmur3 v1.1.8 // indirect
	github.com/wk8/go-ordered-map/v2 v2.1.8 // indirect
	go.uber.org/atomic v1.7.0 // indirect
	go.uber.org/multierr v1.6.0 // indirect
	go.uber.org/zap v1.17.0 // indirect
	golang.org/x/mod v0.16.0 // indirect
	golang.org/x/sys v0.21.0 // indirect
	golang.org/x/tools v0.19.0 // indirect
)

replace github.com/C-Sto/goWMIExec v0.0.1-deva.0.20210704154847-b8ebd6464a06 => github.com/shadow1ng/goWMIExec v0.0.2

//replace (
//	github.com/lcvvvv/appfinger v0.1.1 => ./mylib/github.com/lcvvvv/appfinger
//	github.com/lcvvvv/gonmap v1.3.4 => ./mylib/github.com/lcvvvv/gonmap
//)
