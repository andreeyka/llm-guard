package console

import "time"

// LoginWire is the protected wire body of a login: the access model and its
// credential.
//
// The Wire DTOs are exclusively for the protected authentication endpoints.
// They contain secrets and MUST NOT be logged, persisted or used in diagnostics.
// Ordinary service DTOs deliberately omit the same fields from generic JSON.
type LoginWire struct {
	Meta
	Model      AccessModel `json:"model"`
	Credential string      `json:"credential"`
}

// TicketWire is the protected wire response of ticket.issue. Unlike Ticket, it
// carries the one-time ticket token.
type TicketWire struct {
	Meta
	ID        string        `json:"id"`
	Ticket    string        `json:"ticket"`
	Binding   TicketBinding `json:"binding"`
	ExpiresAt time.Time     `json:"expires_at"`
}

// TicketExchangeWire is the protected wire body of ticket.exchange: the
// one-time ticket and the binding it must match.
type TicketExchangeWire struct {
	Meta
	Ticket  string        `json:"ticket"`
	Binding TicketBinding `json:"binding"`
}

// SessionWire is the protected wire response of ticket.exchange. Unlike
// Session, it carries the session bearer.
type SessionWire struct {
	Meta
	Principal Principal `json:"principal"`
	Session   string    `json:"session"`
	ExpiresAt time.Time `json:"expires_at"`
}
