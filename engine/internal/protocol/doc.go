// Package protocol knows the wire formats of the supported providers: it
// walks the fields of a request body that the model reads and applies
// localized edits, restores originals in JSON and streamed (SSE) responses,
// handles OTLP JSON and protobuf payloads and locates provider credentials.
// Which text is sensitive is decided by the rules, not by this package.
package protocol
