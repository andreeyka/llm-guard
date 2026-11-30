package inspector

import (
	"io"
	"net/http"
	"net/url"

	"github.com/andreeyka/llm-guard/engine/domain"
)

func (h handlers) promotionPatch(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["target"]) != 1 {
		http.Error(w, "expected one promotion target", http.StatusBadRequest)
		return
	}
	var ids promotionIDs
	for _, id := range q["id"] {
		ids = append(ids, domain.RuleID(id))
	}
	if ids != nil && !ids.valid() {
		http.Error(w, "invalid promotion ids", http.StatusBadRequest)
		return
	}
	preview, err := h.control.PromotionPatch(q.Get("target"), ids)
	if err != nil {
		sendProblem(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("ETag", preview.ETag)
	_, _ = io.WriteString(w, preview.Patch)
}
func (h handlers) promoteRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		changeNote
		Target  string       `json:"target"`
		IDs     promotionIDs `json:"ids"`
		Preview string       `json:"preview"`
	}
	if !readChange(w, r, 1<<20, &req) {
		return
	}
	audit, ok := req.audit(w, r)
	if !ok {
		return
	}
	if err := h.control.Promote(req.Target, req.IDs, audit, req.Preview); err != nil {
		sendProblem(w, err)
		return
	}
	send(w, struct {
		Target string `json:"target"`
	}{req.Target}, nil)
}
