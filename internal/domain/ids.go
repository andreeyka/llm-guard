// Package domain defines the shared PII Guard vocabulary and safe value types.
package domain

// Identifiers deliberately have distinct types: they are not interchangeable.
type SessionID string
type RequestID string
type RuleID string
type Placeholder string

// ByteOffset indexes the original UTF-8 bytes, not Unicode code points.
type ByteOffset int
