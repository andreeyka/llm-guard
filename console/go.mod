module github.com/andreeyka/llm-guard/console

go 1.26.0

require (
	github.com/andreeyka/llm-guard/engine v0.0.0
	github.com/mattn/go-sqlite3 v1.14.32
)

replace github.com/andreeyka/llm-guard/engine => ../engine
