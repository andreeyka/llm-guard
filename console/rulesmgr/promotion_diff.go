package rulesmgr

import (
	"bytes"
	"fmt"
	"strings"
)

// promotionDiff compares a project file with the prepared YAML. A nil before creates the file.
func promotionDiff(target string, before, after []byte) string {
	if before != nil && bytes.Equal(before, after) {
		return ""
	}
	oldPath := gitPatchPath("a/rules.d/" + target)
	newPath := gitPatchPath("b/rules.d/" + target)
	var patch strings.Builder
	fmt.Fprintf(&patch, "diff --git %s %s\n", oldPath, newPath)
	if before == nil {
		patch.WriteString("new file mode 100644\n")
		oldPath = "/dev/null"
	}
	fmt.Fprintf(&patch, "--- %s\n+++ %s\n", oldPath, newPath)
	oldLines, newLines := patchLines(before), patchLines(after)
	changes := changedLineRanges(oldLines, newLines)
	const context = 3
	for len(changes) != 0 {
		n := 1
		for n < len(changes) && changes[n].oldStart-changes[n-1].oldEnd <= 2*context {
			n++
		}
		first, last := changes[0], changes[n-1]
		head := min(context, first.oldStart)
		tail := min(context, len(oldLines)-last.oldEnd)
		oldStart, newStart := first.oldStart-head, first.newStart-head
		oldCount, newCount := last.oldEnd+tail-oldStart, last.newEnd+tail-newStart
		fmt.Fprintf(&patch, "@@ -%d,%d +%d,%d @@\n", hunkStart(oldStart, oldCount), oldCount, hunkStart(newStart, newCount), newCount)
		pos := oldStart
		for _, change := range changes[:n] {
			writePatchLines(&patch, ' ', oldLines[pos:change.oldStart])
			writePatchLines(&patch, '-', oldLines[change.oldStart:change.oldEnd])
			writePatchLines(&patch, '+', newLines[change.newStart:change.newEnd])
			pos = change.oldEnd
		}
		writePatchLines(&patch, ' ', oldLines[pos:pos+tail])
		changes = changes[n:]
	}
	return patch.String()
}

func patchLines(data []byte) []string {
	lines := strings.SplitAfter(string(data), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func hunkStart(start, count int) int {
	if count == 0 {
		return start
	}
	return start + 1
}

func writePatchLines(patch *strings.Builder, prefix byte, lines []string) {
	for _, line := range lines {
		patch.WriteByte(prefix)
		patch.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			patch.WriteString("\n\\ No newline at end of file\n")
		}
	}
}

type lineChange struct{ oldStart, oldEnd, newStart, newEnd int }

// Unique lines anchor matching blocks without a quadratic comparison of large files.
func changedLineRanges(oldLines, newLines []string) []lineChange {
	positions := make(map[string]int, len(newLines))
	for i, line := range newLines {
		if _, seen := positions[line]; seen {
			positions[line] = -1
		} else {
			positions[line] = i
		}
	}
	var changes []lineChange
	oldStart, newStart := 0, 0
	addGap := func(oldEnd, newEnd int) {
		for oldStart < oldEnd && newStart < newEnd && oldLines[oldStart] == newLines[newStart] {
			oldStart++
			newStart++
		}
		for oldStart < oldEnd && newStart < newEnd && oldLines[oldEnd-1] == newLines[newEnd-1] {
			oldEnd--
			newEnd--
		}
		if oldStart != oldEnd || newStart != newEnd {
			changes = append(changes, lineChange{oldStart, oldEnd, newStart, newEnd})
		}
	}
	for i, line := range oldLines {
		if j, ok := positions[line]; ok && j >= newStart {
			addGap(i, j)
			oldStart, newStart = i+1, j+1
		}
	}
	addGap(len(oldLines), len(newLines))
	return changes
}

// Git accepts C-style path quoting with octal byte escapes.
func gitPatchPath(path string) string {
	if strings.IndexFunc(path, func(r rune) bool { return r <= ' ' || r >= 127 || r == '"' || r == '\\' }) == -1 {
		return path
	}
	var quoted strings.Builder
	quoted.WriteByte('"')
	for i := 0; i < len(path); i++ {
		c := path[i]
		switch {
		case c == '"' || c == '\\':
			quoted.WriteByte('\\')
			quoted.WriteByte(c)
		case c < ' ' || c >= 127:
			fmt.Fprintf(&quoted, "\\%03o", c)
		default:
			quoted.WriteByte(c)
		}
	}
	quoted.WriteByte('"')
	return quoted.String()
}
