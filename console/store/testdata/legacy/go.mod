module llm-guard/state-contract-test

go 1.26.0

require (
	github.com/andreeyka/llm-guard/console v0.0.0
	github.com/andreeyka/llm-guard/engine v0.0.0
	llm-guard v0.0.0
)

replace llm-guard => ../../../..

replace github.com/andreeyka/llm-guard/console => ../../..

replace github.com/andreeyka/llm-guard/engine => ../../../../engine
