package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
)

func (d *Detector) sendLoop(ctx context.Context) {
	client := &http.Client{Timeout: d.cfg.Webhook.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-d.queue:
			err := d.post(ctx, client, a)
			if ctx.Err() != nil {
				return
			}
			d.mu.Lock()
			dropped := d.dropped
			d.dropped = 0
			if err != "" {
				d.webhook.Failures++
				d.webhook.LastError = err
				d.webhook.LastErrorAt = d.now()
			} else {
				d.webhook.LastSuccessAt = d.now()
			}
			d.mu.Unlock()
			if dropped > 0 {
				slog.Warn("rule alert webhook queue full", "dropped", dropped)
			}
			if err != "" {
				slog.Warn("rule alert webhook failed", "reason", err)
			}
		}
	}
}
func (d *Detector) post(ctx context.Context, client *http.Client, a Alert) string {
	var payload any = a
	if d.cfg.Webhook.Format == "slack" {
		payload = struct {
			Text string `json:"text"`
		}{a.Message}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "Ошибка кодирования сообщения"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.cfg.Webhook.URL, bytes.NewReader(body))
	if err != nil {
		return "Некорректный адрес вебхука"
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	// Transport errors include the URL, which often contains a webhook secret.
	if err != nil {
		return "Ошибка соединения с вебхуком"
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Sprintf("Вебхук вернул HTTP %d", res.StatusCode)
	}
	return ""
}
