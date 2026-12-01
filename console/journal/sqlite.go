package journal

import "github.com/andreeyka/llm-guard/console/internal/sqlitefile"

// Use the same connection protections for writers, readers and legacy cleanup.
const journalDriver = sqlitefile.Driver
