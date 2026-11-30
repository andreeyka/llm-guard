package inspector

import (
	"net/http"
)

func (h handlers) packPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source   string `json:"source"`
		Rollback bool   `json:"rollback"`
		Flows    int    `json:"flows"`
	}
	if !readChange(w, r, maxAuditBody, &req) {
		return
	}
	if req.Source == "" || req.Flows < 0 || req.Flows > maxBacktest {
		http.Error(w, "Укажите источник и число обменов от 1 до 500.", http.StatusBadRequest)
		return
	}
	out, _, err := h.packPreviewResult(r.Context(), req.Source, req.Rollback, req.Flows)
	if err != nil {
		if _, _, known := rulePackError(err); known {
			sendProblem(w, err)
			return
		}
		send(w, nil, err)
		return
	}
	send(w, out, nil)
}

func (h handlers) packChange(rollback bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			changeNote
			Source string `json:"source"`
			Digest string `json:"digest"`
		}
		if !readChange(w, r, maxAuditBody+4096, &req) {
			return
		}
		if req.Source == "" || req.Digest == "" {
			http.Error(w, "Сначала откройте изменения набора.", http.StatusBadRequest)
			return
		}
		audit, ok := req.audit(w, r)
		if !ok {
			return
		}
		if err := h.control.ChangePack(req.Source, rollback, req.Digest, audit); err != nil {
			sendProblem(w, err)
			return
		}
		send(w, struct {
			OK bool `json:"ok"`
		}{true}, nil)
	}
}
