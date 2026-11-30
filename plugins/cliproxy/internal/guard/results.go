package guard

import "github.com/andreeyka/llm-guard/engine"

// One validator for every engine response result (review V1). Only
// PassUpstream may carry a diagnostic Fault together with bytes; Deliver and
// Hold require a nil Fault, Hold carries no output and exists only for Push.
// Anything else, including unknown actions, is an abort.

func validResponse(r engine.ResponseResult) bool {
	switch r.Action {
	case engine.Deliver:
		return r.Fault == nil
	case engine.PassUpstream:
		return true
	}
	return false
}

func validPush(r engine.StreamResult) bool {
	if r.Action == engine.Hold {
		return r.Fault == nil && len(r.Output) == 0
	}
	return validStreamOutput(r)
}

// validFinish rejects Hold: Stream.Finish must flush or abort.
func validFinish(r engine.StreamResult) bool { return validStreamOutput(r) }

func validStreamOutput(r engine.StreamResult) bool {
	switch r.Action {
	case engine.Deliver:
		return r.Fault == nil
	case engine.PassUpstream:
		return true
	}
	return false
}
