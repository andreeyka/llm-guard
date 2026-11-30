package console

import "time"

// These DTOs are exclusively for the protected authentication endpoints.
// They contain secrets and MUST NOT be logged, persisted or used in diagnostics.
// Ordinary service DTOs deliberately omit the same fields from generic JSON.
type LoginWire struct {
	Meta
	Model      AccessModel `json:"model"`
	Credential string      `json:"credential"`
}
type TicketWire struct {
	Meta
	ID        string        `json:"id"`
	Ticket    string        `json:"ticket"`
	Binding   TicketBinding `json:"binding"`
	ExpiresAt time.Time     `json:"expires_at"`
}
type TicketExchangeWire struct {
	Meta
	Ticket  string        `json:"ticket"`
	Binding TicketBinding `json:"binding"`
}
type SessionWire struct {
	Meta
	Principal Principal `json:"principal"`
	Session   string    `json:"session"`
	ExpiresAt time.Time `json:"expires_at"`
}
