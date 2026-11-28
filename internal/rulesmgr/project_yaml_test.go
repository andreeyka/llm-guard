package rulesmgr

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProjectWithEntriesKeepsHandWrittenBytes(t *testing.T) {
	const pre = "# project\r\nversion : 2  # schema\r\nrules:\r\n    # hand written\r\n    - { id : first,  title : 'A' }    # exactly\r\n\r\n    # edit this one\r\n"
	const post = "\r\n    # untouched\r\n    -    id: 'last'\r\n         title: \"Odd spacing\"   # same\r\n"
	const footer = "\r\n# footer\r\n...\r\n"
	source := pre + "    - {id: edited, title: old} # change\r\n" + post + footer
	out, err := projectWithEntries([]byte(source), projectTestEntries(t, "- {id: edited, override: true, title: updated}\n- {id: appended, title: new}\n"))
	if err != nil {
		t.Fatal(err)
	}
	result := string(out)
	want := pre + "    - {id: edited, title: updated} # change\r\n" + post + "    - {id: appended, title: new}\r\n" + footer
	if result != want {
		t.Fatalf("unexpected formatting\ngot  %q\nwant %q", result, want)
	}
}

func TestProjectWithEntriesKeepsNestedComments(t *testing.T) {
	const source = `version: 2
rules:
  - id: edited
    examples:
      # known matches
      match:
        - 'keep' # a hand-checked case
        - stale # obsolete example
      skip: [old]
    layout:
      parts:
        - hide:
            capture: 'group' # capture name
            type: "old"
`
	const patch = `- id: edited
  override: true
  examples: {match: [extra, keep]}
  layout: {parts: [{hide: {capture: group, type: new}}]}
`
	out, err := projectWithEntries([]byte(source), projectTestEntries(t, patch))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# known matches", "match:\n", "- extra\n", "- 'keep' # a hand-checked case", "capture: 'group' # capture name", `type: "new"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, removed := range []string{"stale", "obsolete example", "skip:", "old"} {
		if strings.Contains(string(out), removed) {
			t.Errorf("retained %q in\n%s", removed, out)
		}
	}
}

func TestProjectWithEntriesAppendsBeforeNextKey(t *testing.T) {
	const first = "rules:\n- { id : x }\n"
	const tail = "\n# schema follows\nversion : 2  # keep"
	source := []byte(first + tail)
	result, err := projectWithEntries(source, projectTestEntries(t, "- {id: y}\n"))
	if err != nil || string(result) != first+"- {id: y}\n"+tail {
		t.Fatalf("appended document = %q (%v)", result, err)
	}
}

func TestProjectWithEntriesUpdatesInlineDocument(t *testing.T) {
	source := []byte("{version: 2, rules: [{id: x, title: old}, {id: y}]}\n")
	result, err := projectWithEntries(source, projectTestEntries(t, "- {id: x, override: true, title: updated}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Rules []struct{ ID, Title string } }
	if err := yaml.Unmarshal(result, &got); err != nil || len(got.Rules) != 2 || got.Rules[0].Title != "updated" || got.Rules[1].ID != "y" {
		t.Fatalf("inline document = %s (%v)", result, err)
	}
}

func projectTestEntries(t *testing.T, source string) []*yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(source), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Content[0].Content
}
