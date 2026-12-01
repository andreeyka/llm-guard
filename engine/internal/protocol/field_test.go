package protocol

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// describe renders the fields of a tool argument object as the rules see them.
func describe(t *testing.T, args string) []string {
	t.Helper()
	body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"f","input":` + args + `}]}]}`
	doc, err := PrepareRequestDocument([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	_, err = doc.RedactFields(domain.WireFormatClaude, func(f Field) ([]domain.BodyEdit, error) {
		const prefix = "/messages/0/content/0/input"
		// This table describes argument values and coordinate structures. Keys
		// and envelope syntax have separate path and protection regressions.
		if !strings.HasPrefix(f.Path, prefix) || strings.HasSuffix(f.Path, "/~key") {
			return nil, nil
		}
		path := strings.TrimPrefix(f.Path, prefix)
		switch {
		case f.Structure != "":
			parts := f.Parts()
			for i := range parts {
				parts[i].Path = strings.TrimPrefix(parts[i].Path, prefix)
			}
			got = append(got, fmt.Sprintf("%s %s %q %v", f.Structure, path, f.Text, parts))
		default:
			got = append(got, fmt.Sprintf("text %s key=%s %q", path, f.Key, f.Text))
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestArgumentFields(t *testing.T) {
	for _, tc := range []struct {
		args string
		want []string
	}{
		{`{"user":"ivan","tags":["a"],"n":5}`, []string{`text /user key=user "ivan"`, `text /tags/0 key=tags "a"`}},
		{`{"lat":55.75,"name":"x","lon":37.61}`, []string{
			`geo_point  "55.75, 37.61" [{/lat 55.75} {/lon 37.61}]`, `text /name key=name "x"`}},
		{`{"Latitude":"55.75","lng":37.61}`, []string{`geo_point  "55.75, 37.61" [{/Latitude 55.75} {/lng 37.61}]`}},
		{`{"lat":1.5,"latitude":1.5,"lon":3}`, []string{`geo_point  "1.5, 3" [{/lat 1.5} {/latitude 1.5} {/lon 3}]`}},
		// Synonyms that disagree name no single point; a lone axis is not one.
		{`{"lat":1.5,"latitude":2.5,"lon":3}`, nil},
		{`{"lat":"55.75","label":"home"}`, []string{`text /lat key=lat "55.75"`, `text /label key=label "home"`}},
		{`{"lat":95,"lon":37}`, nil},
		{`{"type":"LineString","coordinates":[[37.6,55.7,120],[37.7,55.8]]}`, []string{
			`text /type key=type "LineString"`,
			`geo_point /coordinates/0 "55.7, 37.6" [{/coordinates/0/1 55.7} {/coordinates/0/0 37.6}]`,
			`geo_point /coordinates/1 "55.8, 37.7" [{/coordinates/1/1 55.8} {/coordinates/1/0 37.7}]`}},
		{`{"type":"Feature","bbox":[37.3,55.5,37.9,55.9]}`, []string{
			`text /type key=type "Feature"`,
			`geo_bbox /bbox "55.5, 37.3; 55.9, 37.9" [{/bbox/1 55.5} {/bbox/0 37.3} {/bbox/3 55.9} {/bbox/2 37.9}]`}},
		// A bbox outside a GeoJSON object is a plain array of numbers.
		{`{"bbox":[37.3,55.5,37.9,55.9]}`, nil},
	} {
		if got := describe(t, tc.args); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.args, got, tc.want)
		}
	}
}

func TestStructureIsReplacedWhole(t *testing.T) {
	body := `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"f","input":{"lat":"55.75","latitude":"55.75","lon":37.61}}]}]}`
	doc, err := PrepareRequestDocument([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		replacement string
		want        string
	}{
		{"10.5, -20.25", `{"lat":"10.5","latitude":"10.5","lon":-20.25}`},
		{"[dlp:coordinates:2hqwjm5V]", ""},
		{"10.5, 200", ""},
		{"10.5; 20", ""},
	} {
		result, err := doc.RedactFields(domain.WireFormatClaude, func(f Field) ([]domain.BodyEdit, error) {
			if f.Structure == "" {
				return nil, nil
			}
			edits, ok := f.Distribute(tc.replacement)
			if !ok {
				return nil, errNeedsNormalize
			}
			return edits, nil
		})
		if tc.want == "" {
			if err == nil {
				t.Errorf("%q accepted", tc.replacement)
			}
			continue
		}
		out, _ := ApplyBodyEdits(doc.Body, result.Edits)
		if err != nil || !strings.Contains(string(out), tc.want) {
			t.Errorf("%q: %s %v", tc.replacement, out, err)
		}
	}
}

func TestVisitJSON(t *testing.T) {
	var got []string
	err := VisitJSON([]byte(`{"meta":{"tz":"PST","at":{"lat":1,"lon":2}},"args":"{\"user\":\"ivan\"}"}`), func(f Field) error {
		got = append(got, fmt.Sprintf("%s %s key=%s %q", f.Structure, f.Path, f.Key, f.Text))
		return nil
	})
	want := []string{
		` /meta key= "meta"`, ` /meta/tz key= "tz"`, ` /meta/tz key=tz "PST"`, ` /meta/at key= "at"`,
		`geo_point /meta/at key= "1, 2"`, ` /meta/at/lat key= "lat"`, ` /meta/at/lon key= "lon"`,
		` /args key= "args"`, ` /args key=args "{\"user\":\"ivan\"}"`, ` /args/user key= "user"`, ` /args/user key=user "ivan"`,
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, raw := range []string{`{"parts":[{"inlineData":{"data":"AAAA"}}]}`, `{"image":"data:image/png;base64,AAAA"}`} {
		if err := VisitJSON([]byte(raw), func(Field) error { return nil }); err != ErrOpaque {
			t.Errorf("%s: %v", raw, err)
		}
	}
}
