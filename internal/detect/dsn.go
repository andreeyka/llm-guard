package detect

import "strings"

func mysqlFields(raw string) ([]fieldSpan, bool) {
	at := strings.LastIndex(raw, "@tcp(")
	unix := false
	if at < 0 {
		at = strings.LastIndex(raw, "@unix(")
		unix = true
	}
	if at < 0 {
		return nil, false
	}
	var f fields
	f.credentials(raw[:at], 0)
	start := at + 5
	if unix {
		start++
	}
	i := strings.Index(raw[start:], ")/")
	if i < 0 {
		return nil, false
	}
	end := start + i
	if unix {
		f.segments("path_segment", raw[start:end], start, func(r rune) bool { return r == '/' })
	} else if !f.authority(raw[start:end], start, false) {
		return nil, false
	}
	f.pathQuery(raw, end+1, "dbname")
	return f, true
}
func pgFields(raw string) ([]fieldSpan, bool) {
	var f fields
	for i := 0; i < len(raw); {
		for i < len(raw) && strings.ContainsRune(" \t\n\r", rune(raw[i])) {
			i++
		}
		if i == len(raw) {
			break
		}
		eq := strings.IndexByte(raw[i:], '=')
		if eq <= 0 {
			return nil, false
		}
		role := strings.TrimSpace(raw[i : i+eq])
		i += eq + 1
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		quoted := i < len(raw) && raw[i] == '\''
		if quoted {
			i++
		}
		start := i
		for i < len(raw) {
			if raw[i] == '\\' {
				if i+1 >= len(raw) {
					return nil, false
				}
				i += 2
				continue
			}
			if quoted && raw[i] == '\'' || !quoted && strings.ContainsRune(" \t\n\r", rune(raw[i])) {
				break
			}
			i++
		}
		end := i
		if quoted {
			if i >= len(raw) {
				return nil, false
			}
			i++
		}
		if role == "host" || role == "port" {
			base := start
			for _, part := range strings.Split(raw[start:end], ",") {
				if role == "port" && !portText(part) {
					return nil, false
				}
				f.add(role, base, base+len(part))
				base += len(part) + 1
			}
		} else {
			f.add(role, start, end)
		}
	}
	return f, true
}
