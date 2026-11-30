module github.com/andreeyka/llm-guard/plugins/cliproxy

go 1.26.10

require (
	github.com/andreeyka/llm-guard/console v0.0.0
	github.com/andreeyka/llm-guard/engine v0.0.0
	github.com/router-for-me/CLIProxyAPI/v8 v8.1.8
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/MoeForge/moego v0.1.0-alpha.5 // indirect
	github.com/mattn/go-sqlite3 v1.14.32 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace (
	github.com/andreeyka/llm-guard/console => ../../console
	github.com/andreeyka/llm-guard/engine => ../../engine
)
