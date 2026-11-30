package rulesmgr

import (
	"bytes"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/andreeyka/llm-guard/engine/catalog"
)

func projectWithEntries(before []byte, moved []*yaml.Node) ([]byte, error) {
	if before == nil {
		before = []byte("version: 2\nrules: []\n")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(before, &document); err != nil {
		return nil, err
	}
	root := document.Content[0] // Loaded project documents have been validated.
	rulesIndex := field(root, "rules")
	if rulesIndex < 0 {
		// An exceptions-only project layer gains its first rule list.
		root.Content = append(root.Content, scalar("!!str", "rules"), &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: moved})
		return encodeProjectNode(&document)
	}
	rules := root.Content[rulesIndex]
	orig := consoleDoc{entries: rules.Content}
	edits := make(map[int]*yaml.Node)
	for _, patch := range moved {
		id, _ := entryInfo(patch)
		if i := orig.find(id); i >= 0 {
			entry := orig.entries[i]
			var previous, next any
			if err := entry.Decode(&previous); err != nil {
				return nil, err
			}
			mergeProjectEntry(entry, patch)
			if err := entry.Decode(&next); err != nil {
				return nil, err
			}
			if !reflect.DeepEqual(previous, next) {
				edits[i] = patch
			}
		} else {
			rules.Content = append(rules.Content, patch)
		}
	}
	if len(edits) == 0 && len(orig.entries) == len(rules.Content) {
		return before, nil
	}
	if len(orig.entries) == 0 {
		rules.Style &^= yaml.FlowStyle
	} else if rules.Style&yaml.FlowStyle == 0 {
		nextKeyLine := 0
		if rulesIndex+1 < len(root.Content) {
			nextKeyLine = root.Content[rulesIndex+1].Line
		}
		result := spliceProjectEntries(before, rules, len(orig.entries), edits, nextKeyLine)
		// Unusual layouts (e.g. a block scalar with trailing blank lines)
		// can cross a line boundary. Check the spliced document before using it.
		var got, want any
		if result != nil && yaml.Unmarshal(result, &got) == nil && root.Decode(&want) == nil && reflect.DeepEqual(got, want) {
			return result, nil
		}
	}
	return encodeProjectNode(&document)
}

// Overlay values replace complete fields; retain the destination's id and override marker.
func mergeProjectEntry(entry, patch *yaml.Node) {
	for i := 0; i < len(patch.Content); i += 2 {
		key, val := patch.Content[i], patch.Content[i+1]
		if key.Value == "id" || key.Value == "override" {
			continue
		}
		if j := field(entry, key.Value); j >= 0 {
			entry.Content[j] = projectValue(entry.Content[j], val)
		} else {
			entry.Content = append(entry.Content, key, val)
		}
	}
}

// Take values and membership from the patch, presentation from surviving project nodes.
func projectValue(old, next *yaml.Node) *yaml.Node {
	out := *next
	out.HeadComment, out.LineComment, out.FootComment = old.HeadComment, old.LineComment, old.FootComment
	if old.Kind != next.Kind || old.ShortTag() != next.ShortTag() {
		return &out
	}
	out.Style = old.Style
	out.Content = slices.Clone(next.Content)
	switch next.Kind {
	case yaml.MappingNode:
		for i := 0; i < len(next.Content); i += 2 {
			if j := field(old, next.Content[i].Value); j >= 0 {
				out.Content[i] = old.Content[j-1]
				out.Content[i+1] = projectValue(old.Content[j], next.Content[i+1])
			}
		}
	case yaml.SequenceNode:
		// Reserve exact matches before pairing edited mappings at the same index.
		byValue := make(map[string][]int, len(old.Content))
		for i, child := range old.Content {
			if key := projectItemKey(child); key != "" {
				byValue[key] = append(byValue[key], i)
			}
		}
		used := make([]bool, len(old.Content))
		for i, child := range next.Content {
			key := projectItemKey(child)
			if indices := byValue[key]; len(indices) > 0 {
				j := indices[0]
				used[j] = true
				byValue[key] = indices[1:]
				out.Content[i] = projectValue(old.Content[j], child)
			}
		}
		for i, child := range next.Content {
			if out.Content[i] == child && child.Kind == yaml.MappingNode && i < len(used) && !used[i] && old.Content[i].Kind == yaml.MappingNode {
				out.Content[i] = projectValue(old.Content[i], child)
			}
		}
	}
	return &out
}

func projectItemKey(n *yaml.Node) string {
	if n.Kind == yaml.ScalarNode {
		return n.ShortTag() + "\x00" + n.Value
	}
	var value any
	if err := n.Decode(&value); err != nil {
		return ""
	}
	raw, err := yaml.Marshal(value)
	if err != nil {
		return ""
	}
	return string(raw)
}

// Replace only edited sequence items. Keep surrounding comments and blank lines verbatim.
func spliceProjectEntries(before []byte, rules *yaml.Node, originalCount int, edits map[int]*yaml.Node, nextKeyLine int) []byte {
	lines := strings.SplitAfter(string(before), "\n")
	indent := strings.Repeat(" ", rules.Column-1)
	end := len(lines)
	if nextKeyLine > 0 {
		end = nextKeyLine - 1
		if end > len(lines) {
			return nil
		}
	}
	starts := make([]int, originalCount+1)
	for i, entry := range rules.Content[:originalCount] {
		n := entry.Line - 1
		if n < 0 || n >= end || (i > 0 && n <= starts[i-1]) || !strings.HasPrefix(lines[n], indent+"- ") {
			return nil
		}
		starts[i] = n
	}
	for i := starts[originalCount-1] + 1; i < end; i++ {
		if strings.HasPrefix(lines[i], "...") || strings.HasPrefix(lines[i], "---") {
			end = i
			break
		}
	}
	starts[originalCount] = end
	trimTrivia := func(start, end int) int {
		for end > start {
			line := strings.TrimSpace(lines[end-1])
			if line != "" && !strings.HasPrefix(line, "#") {
				break
			}
			end--
		}
		return end
	}
	var out strings.Builder
	cursor := 0
	writeEntries := func(entries []*yaml.Node, crlf bool) bool {
		encoded, err := encodeProjectNode(&yaml.Node{Kind: yaml.SequenceNode, Content: entries})
		if err != nil {
			return false
		}
		eol := "\n"
		if crlf {
			eol = "\r\n"
		}
		for line := range strings.SplitSeq(strings.TrimSuffix(string(encoded), "\n"), "\n") {
			out.WriteString(indent)
			out.WriteString(line)
			out.WriteString(eol)
		}
		return true
	}
	for i, start := range starts[:originalCount] {
		patch := edits[i]
		if patch == nil {
			continue
		}
		stop := trimTrivia(start, starts[i+1])
		var item yaml.Node
		if err := yaml.Unmarshal([]byte(strings.Join(lines[start:stop], "")), &item); err != nil || len(item.Content) != 1 || len(item.Content[0].Content) != 1 {
			return nil
		}
		entry := item.Content[0].Content[0]
		mergeProjectEntry(entry, patch)
		out.WriteString(strings.Join(lines[cursor:start], ""))
		if !writeEntries([]*yaml.Node{entry}, strings.HasSuffix(lines[start], "\r\n")) {
			return nil
		}
		cursor = stop
	}
	if added := rules.Content[originalCount:]; len(added) > 0 {
		pos := trimTrivia(starts[originalCount-1], end)
		out.WriteString(strings.Join(lines[cursor:pos], ""))
		if pos > 0 && !strings.HasSuffix(lines[pos-1], "\n") && cursor < pos {
			out.WriteByte('\n')
		}
		if !writeEntries(added, strings.HasSuffix(lines[starts[0]], "\r\n")) {
			return nil
		}
		cursor = pos
	}
	out.WriteString(strings.Join(lines[cursor:], ""))
	return []byte(out.String())
}

func encodeProjectNode(n *yaml.Node) ([]byte, error) {
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	catalog.PreserveMultilineText(n)
	if err := enc.Encode(n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
