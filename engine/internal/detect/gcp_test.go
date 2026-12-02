package detect

import "testing"

// The key file head and the PEM key stay two findings: the key never joins
// the head, and no member after the key is swallowed.
func TestServiceAccountKeepsPEMSeparate(t *testing.T) {
	g := fixtureEngine(t, "")
	text := `{"type": "service_account", "project_id": "demo-project", "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n-----END PRIVATE KEY-----\n", "client_id": "1"}`
	r, err := g.Detect(t.Context(), text)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range r.Findings {
		got = append(got, string(f.RuleID)+"="+text[f.Span.Start:f.Span.End])
	}
	want := []string{
		`gcp_service_account="type": "service_account", "project_id": "demo-project", "private_key":`,
		`private_key_pem=-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n-----END PRIVATE KEY-----`,
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %q", got)
	}
}
