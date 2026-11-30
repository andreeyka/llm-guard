package inspector

import (
	"github.com/andreeyka/llm-guard/console"
	"net/http"
)

func (h handlers) hitSnippet(w http.ResponseWriter, r *http.Request) {
	res, p := h.snippet(r.Context(), r.PathValue("flow"), r.PathValue("hit"))
	if p != nil {
		if p.kind == "" {
			send(w, nil, p.ServiceError)
			return
		}
		_, status := console.ProblemFor(p.ServiceError)
		writeProblem(w, status, ruleProblem{Kind: p.kind, Message: p.Message})
		return
	}
	send(w, res, nil)
}
