package inspector

import (
	"net/http"

	"github.com/andreeyka/llm-guard/console/localauth"
)

func sameOrigin(r *http.Request) bool { return localauth.SameOrigin(r) }

// KeySubject is the audited subject of changes made with the console key.
const KeySubject = "console-key"
