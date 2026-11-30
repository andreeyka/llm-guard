module llm-guard

go 1.26.0

require (
	github.com/BurntSushi/toml v1.6.0
	github.com/andybalholm/brotli v1.2.1
	github.com/klauspost/compress v1.18.6
	github.com/lqqyt2423/go-mitmproxy v1.9.5
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	gopkg.in/yaml.v3 v3.0.1
)

require golang.org/x/crypto v0.59.0

require (
	github.com/andreeyka/llm-guard/console v0.0.0
	github.com/andreeyka/llm-guard/engine v0.0.0
	github.com/golang/groupcache v0.0.0-20210331224755-41bb18bfe9da // indirect
	github.com/google/uuid v1.6.0
	github.com/gorilla/websocket v1.5.3 // indirect
	github.com/mattn/go-sqlite3 v1.14.32 // indirect
	github.com/sirupsen/logrus v1.9.4 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/lqqyt2423/go-mitmproxy => ./third_party/go-mitmproxy

replace github.com/andreeyka/llm-guard/engine => ./engine

replace github.com/andreeyka/llm-guard/console => ./console
