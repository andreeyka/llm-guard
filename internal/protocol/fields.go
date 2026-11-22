package protocol

import "llm-guard/internal/domain"

func (r *redaction) invalid() { r.err = &domain.Error{Code: domain.ErrorCodeInvalidInput} }

// walkStrings visits value leaves in wire order, including leaves inside arrays.
// A key's spelling contributes to the pointer but never becomes a text value.
func walkStrings(v any, path string, visit func(*jsonString, string) error) error {
	switch value := v.(type) {
	case *jsonString:
		return visit(value, path)
	case *jsonObject:
		for _, key := range value.keys {
			if err := walkStrings(value.field(key), joinPath(path, key), visit); err != nil {
				return err
			}
		}
	case *jsonArray:
		for i, child := range value.items {
			if err := walkStrings(child, indexPath(path, i), visit); err != nil {
				return err
			}
		}
	}
	return nil
}

// Tool declarations and schemas can nest. Description text belongs to the
// model context, while function names, schema keys and enum values are syntax.
func (r *redaction) descriptions(v any, path string) {
	switch value := v.(type) {
	case *jsonObject:
		for _, key := range value.keys {
			p := joinPath(path, key)
			if key == "description" {
				if node, ok := value.field(key).(*jsonString); ok {
					r.text(node, p)
					continue
				}
			}
			r.descriptions(value.field(key), p)
		}
	case *jsonArray:
		for i, child := range value.items {
			r.descriptions(child, indexPath(path, i))
		}
	}
}
