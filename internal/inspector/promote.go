package inspector

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/andreeyka/llm-guard/engine/domain"
)

type promotionIDs []domain.RuleID

func (ids promotionIDs) valid() bool {
	return len(ids) > 0 && !slices.Contains(ids, "")
}

// Only omission selects every entry. An explicit selection must contain an ID.
func (ids *promotionIDs) UnmarshalJSON(data []byte) error {
	var selected []domain.RuleID
	if err := json.Unmarshal(data, &selected); err != nil {
		return err
	}
	*ids = selected
	if !ids.valid() {
		return errors.New("invalid promotion ids")
	}
	return nil
}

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
