package inspector

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/andreeyka/llm-guard/console/rulesmgr"
	"github.com/andreeyka/llm-guard/engine/catalog"
)

func (h handlers) changeException(w http.ResponseWriter, r *http.Request) {
	var req struct {
		changeNote
		Exception json.RawMessage `json:"exception"`
	}
	if !readChange(w, r, maxRuleSource+maxAuditBody, &req) {
		return
	}
	audit, ok := req.audit(w, r)
	if !ok {
		return
	}
	change := h.control.AddException
	if r.Method == http.MethodDelete {
		change = h.control.RemoveException
	}
	entry, err := catalog.DecodeException(req.Exception)
	if err == nil {
		err = change(entry, audit)
	}
	if err != nil {
		p, status := problem(err)
		switch {
		case errors.Is(err, rulesmgr.ErrExceptionExists):
			p = ruleProblem{Kind: "exists", Message: "Такое исключение уже есть в каталоге."}
			status = http.StatusConflict
		case errors.Is(err, rulesmgr.ErrExceptionNotFound):
			p = ruleProblem{Kind: "missing", Message: "В слое консоли нет такого исключения. Обновите список."}
			status = http.StatusConflict
		case strings.HasPrefix(p.Field, "exceptions["):
			p.Message = "Проверьте запись. Укажите одно точное значение или выражение RE2, известные типы и непустые ID правил."
		case errors.Is(err, rulesmgr.ErrConsoleChanged):
			p.Message = "Файл консоли изменился на диске. Перечитайте правила перед сохранением."
		}
		writeProblem(w, status, p)
		return
	}
	slog.Info("console exception changed", "method", r.Method, "remote", audit.Remote)
	send(w, struct{}{}, nil)
}
