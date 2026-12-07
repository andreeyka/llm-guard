package guard

import (
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// hostKeys are owned by CPA in the same plugins.configs.<id> section.
var hostKeys = map[string]bool{"enabled": true, "priority": true, "required": true, "store": true}

// unknownKeys lists configuration keys the plugin does not know (typos
// such as audit_requird). They are reported on the status page rather than
// refused: CPA may add its own keys to the section. Removed keys are known:
// ParseConfig refuses them with a hint instead.
func unknownKeys(raw []byte) []string {
	var doc map[string]any
	if yaml.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []string
	walkKeys("", doc, reflect.TypeOf(Config{}), &out)
	sort.Strings(out)
	return out
}

func walkKeys(prefix string, doc map[string]any, t reflect.Type, out *[]string) {
	fields := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := strings.Split(f.Tag.Get("yaml"), ",")[0]
		if name != "" && name != "-" {
			fields[name] = f.Type
		}
	}
	for k, v := range doc {
		ft, ok := fields[k]
		if !ok {
			if _, removed := removedKeys[prefix+k]; !removed && (prefix != "" || !hostKeys[k]) {
				*out = append(*out, prefix+k)
			}
			continue
		}
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if sub, isMap := v.(map[string]any); isMap && ft.Kind() == reflect.Struct && ft.PkgPath() == reflect.TypeOf(Config{}).PkgPath() {
			walkKeys(prefix+k+".", sub, ft, out)
		}
	}
}
