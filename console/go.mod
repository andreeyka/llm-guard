module github.com/andreeyka/llm-guard/console

go 1.26.0

require (
	github.com/andreeyka/llm-guard/engine v0.0.0
	github.com/mattn/go-sqlite3 v1.14.32
	gopkg.in/yaml.v3 v3.0.1
)

require (
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/andreeyka/llm-guard/engine => ../engine
