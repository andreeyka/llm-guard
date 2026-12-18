// Package journal is the AI journal: an encrypted SQLite store of the
// exchanges a host protected, with their bodies, rule hits and the rule
// sources that produced them. A Sink turns engine events into records, a
// Writer applies the capture policy and size limits, and the Store answers
// the console's queries, analytics and alert counts within the retention TTL.
package journal
