// Command benchbody writes a deterministic OpenAI Chat request of about
// <kib> KiB to stdout for the stand's end-to-end overhead measurement
// (scripts/e2e.sh bench). The user message is code-like text with a
// GitHub token and an e-mail address every ~4 KiB, like the E3/E5 corpora.
//
//	benchbody <kib>
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func main() {
	kib, err := strconv.Atoi(os.Args[len(os.Args)-1])
	if err != nil || kib <= 0 {
		fmt.Fprintln(os.Stderr, "usage: benchbody <kib>")
		os.Exit(2)
	}
	var b strings.Builder
	for i := 0; b.Len() < kib<<10; i++ {
		fmt.Fprintf(&b, "func handler%d(ctx context.Context, db *sql.DB) (int, error) {\n", i)
		fmt.Fprintf(&b, "\trows, err := db.QueryContext(ctx, \"SELECT id, name FROM items WHERE shard = %d\")\n", i%97)
		b.WriteString("\tif err != nil {\n\t\treturn 0, fmt.Errorf(\"query: %w\", err)\n\t}\n\tdefer rows.Close()\n")
		if i%20 == 0 {
			fmt.Fprintf(&b, "\t// token ghp_%s owner dev%d@example.org\n", token(i), i)
		}
		b.WriteString("\treturn countRows(rows), nil\n}\n\n")
	}
	body, _ := json.Marshal(map[string]any{
		"model":    "echo",
		"messages": []any{map[string]any{"role": "user", "content": b.String()}},
	})
	os.Stdout.Write(body)
}

// token is a deterministic high-entropy 36-character alphanumeric string.
func token(i int) string {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	sum := sha256.Sum256([]byte(strconv.Itoa(i)))
	out := make([]byte, 36)
	for j := range out {
		out[j] = alphabet[int(sum[j%32]+byte(j))%len(alphabet)]
	}
	return string(out)
}
