package catalog

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andreeyka/llm-guard/engine/internal/domain"
)

// Dataset is a named table of entries, each with Arity surface forms, such as
// the six case forms of a place name. Rules read a dataset as a lexicon to
// search for (Rule.Lexicon) or as a pool of replacements (AliasSource.Pool).
// The engine knows nothing about the language of a dataset: templates,
// guesses and slot hints describe its grammar declaratively, and the catalog
// expands them once, when the YAML loads.
type Dataset struct {
	// Arity is the number of forms of every entry: 1 for an invariant pool.
	Arity int `yaml:"arity" json:"arity"`
	// Templates are named endings, one per form, appended to a stem.
	Templates map[string][]string `yaml:"templates,omitempty" json:"templates,omitempty"`
	Entries   []DatasetEntry      `yaml:"entries" json:"entries"`
	// Guess lists templates that derive the forms of a value missing from the
	// dataset from its ending, longest ending first. A value no template
	// explains keeps its own spelling in every form.
	Guess []string `yaml:"guess,omitempty" json:"guess,omitempty"`
	// SlotHints choose among equal forms of one entry by the word that
	// precedes the value, such as a preposition that governs a case.
	SlotHints map[string]int `yaml:"slot_hints,omitempty" json:"slot_hints,omitempty"`
	// CaseVariants registers the upper, lower and title spellings of each
	// replacement form, so a reply that changes the case still restores.
	CaseVariants bool `yaml:"case_variants,omitempty" json:"case_variants,omitempty"`
	// Translit spells a replacement in ASCII when the value it replaces is
	// ASCII: each key is replaced with its value.
	Translit map[string]string `yaml:"translit,omitempty" json:"translit,omitempty"`

	table *Table
}

// DatasetEntry is one entry: a stem with a template, several stems sharing a
// template (each its own entry), or explicit forms. One explicit form stands
// for all of them, as for an indeclinable name.
type DatasetEntry struct {
	Stem     string   `yaml:"stem,omitempty" json:"stem,omitempty"`
	Stems    []string `yaml:"stems,omitempty" json:"stems,omitempty"`
	Template string   `yaml:"template,omitempty" json:"template,omitempty"`
	Forms    []string `yaml:"forms,omitempty" json:"forms,omitempty"`
}

// Limits keep a dataset small enough to compile into every policy.
const (
	MaxDatasetArity   = 16
	MaxDatasetEntries = 1 << 14
	maxDatasetForm    = 128
)

// Table is the compiled, immutable form of a dataset.
type Table struct {
	ID      string
	Arity   int
	entries [][]string
	// byForm maps a folded form to its first entry and slot.
	byForm       map[string]domain.Lexeme
	guess        [][]string
	hints        map[string]int
	caseVariants bool
	translit     *strings.Replacer
	shapes       []string
}

// Table returns the compiled dataset; nil before the dataset is validated.
func (d *Dataset) Table() *Table {
	if d == nil {
		return nil
	}
	return d.table
}

// Len is the number of entries.
func (t *Table) Len() int { return len(t.entries) }

// Entry returns the forms of an entry. The slice must not be changed.
func (t *Table) Entry(i int) []string { return t.entries[i] }

// Shape describes which forms of an entry are equal: form i is written as
// the index of the first form equal to it.
func (t *Table) Shape(i int) string { return t.shapes[i] }

// CaseVariants reports whether replacements register their case variants.
func (t *Table) CaseVariants() bool { return t.caseVariants }

// Transliterate spells a form with the dataset's ASCII table; it returns the
// form unchanged when the dataset has none.
func (t *Table) Transliterate(form string) string {
	if t.translit == nil {
		return form
	}
	return t.translit.Replace(form)
}

// Lookup finds the entry and slot of a form, ignoring case.
func (t *Table) Lookup(form string) (domain.Lexeme, bool) {
	l, ok := t.byForm[FoldForm(form)]
	return l, ok
}

// Paradigm returns the forms of a value and its slot: the entry of a
// dataset form, else the forms the first guess template derives, else the
// value itself in every form.
func (t *Table) Paradigm(value string) ([]string, int) {
	if l, ok := t.Lookup(value); ok {
		return t.entries[l.Entry-1], int(l.Slot)
	}
	folded := FoldForm(value)
	best, bestSlot, bestLen := []string(nil), 0, -1
	for _, template := range t.guess {
		for slot, ending := range template {
			if len(ending) <= bestLen || !strings.HasSuffix(folded, FoldForm(ending)) {
				continue
			}
			stem := value[:len(value)-len(ending)]
			if stem == "" {
				continue
			}
			forms := make([]string, len(template))
			for i, e := range template {
				forms[i] = stem + matchCase(e, value)
			}
			best, bestSlot, bestLen = forms, slot, len(ending)
		}
	}
	if best != nil {
		return best, bestSlot
	}
	forms := make([]string, t.Arity)
	for i := range forms {
		forms[i] = value
	}
	return forms, 0
}

// Hint returns the slot a preceding word selects.
func (t *Table) Hint(word string) (int, bool) {
	slot, ok := t.hints[FoldForm(word)]
	return slot, ok
}

// Forms calls yield for every distinct folded form with its first entry and slot.
func (t *Table) Forms(yield func(form string, l domain.Lexeme) bool) {
	for _, form := range slices.Sorted(maps.Keys(t.byForm)) {
		if !yield(form, t.byForm[form]) {
			return
		}
	}
}

// FoldForm is the case-insensitive key of a form.
func FoldForm(s string) string { return strings.ToLower(s) }

func matchCase(word, exemplar string) string {
	switch {
	case strings.ToLower(exemplar) == exemplar:
		return strings.ToLower(word)
	case strings.ToUpper(exemplar) == exemplar && strings.ToLower(exemplar) != exemplar:
		return strings.ToUpper(word)
	default:
		return word
	}
}

func validForm(s string) bool {
	return strings.TrimSpace(s) == s && s != "" && len(s) <= maxDatasetForm && utf8.ValidString(s) &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) })
}

// compile validates a dataset, expands its templates and builds its table.
func (d *Dataset) compile(id string) error {
	invalid := func(field, detail string) error {
		return &ConfigError{Kind: ConfigErrorInvalidDataset, Field: "datasets." + id + field, Detail: detail}
	}
	if !validGroup(id) {
		return invalid("", "a dataset name is [a-z0-9_-]{1,64}")
	}
	if d.Arity < 1 || d.Arity > MaxDatasetArity {
		return invalid(".arity", fmt.Sprintf("arity must be 1 to %d", MaxDatasetArity))
	}
	for _, name := range slices.Sorted(maps.Keys(d.Templates)) {
		endings := d.Templates[name]
		if !validGroup(name) || len(endings) != d.Arity {
			return invalid(".templates."+name, "a template has one ending per form")
		}
		for i, e := range endings {
			if !utf8.ValidString(e) || len(e) > maxDatasetForm || strings.TrimSpace(e) != e {
				return invalid(fmt.Sprintf(".templates.%s[%d]", name, i), "invalid ending")
			}
		}
	}
	t := &Table{ID: id, Arity: d.Arity, byForm: map[string]domain.Lexeme{}, caseVariants: d.CaseVariants}
	add := func(field string, forms []string) error {
		if len(t.entries) >= MaxDatasetEntries {
			return invalid(field, "too many entries")
		}
		for i, form := range forms {
			if !validForm(form) {
				return invalid(fmt.Sprintf("%s.forms[%d]", field, i), "invalid form")
			}
		}
		t.entries = append(t.entries, forms)
		at := uint32(len(t.entries))
		var shape strings.Builder
		for slot, form := range forms {
			shape.WriteByte(byte('a' + slices.Index(forms, form)))
			if _, seen := t.byForm[FoldForm(form)]; !seen {
				t.byForm[FoldForm(form)] = domain.Lexeme{Entry: at, Slot: uint8(slot)}
			}
		}
		t.shapes = append(t.shapes, shape.String())
		return nil
	}
	expand := func(field, stem, template string) error {
		endings, ok := d.Templates[template]
		if !ok {
			return invalid(field+".template", "no template named "+template)
		}
		forms := make([]string, d.Arity)
		for i, e := range endings {
			forms[i] = stem + e
		}
		return add(field, forms)
	}
	if len(d.Entries) == 0 {
		return invalid(".entries", "a dataset needs entries")
	}
	for i, e := range d.Entries {
		field := fmt.Sprintf(".entries[%d]", i)
		switch {
		case len(e.Forms) > 0 && e.Stem == "" && len(e.Stems) == 0 && e.Template == "":
			forms := e.Forms
			if len(forms) == 1 {
				forms = slices.Repeat(forms, d.Arity)
			}
			if len(forms) != d.Arity {
				return invalid(field+".forms", "explicit forms list one form, or one per slot")
			}
			if err := add(field, slices.Clone(forms)); err != nil {
				return err
			}
		case e.Stem != "" && len(e.Stems) == 0 && e.Template != "" && len(e.Forms) == 0:
			if err := expand(field, e.Stem, e.Template); err != nil {
				return err
			}
		case len(e.Stems) > 0 && e.Stem == "" && e.Template != "" && len(e.Forms) == 0:
			for j, stem := range e.Stems {
				if err := expand(fmt.Sprintf("%s.stems[%d]", field, j), stem, e.Template); err != nil {
					return err
				}
			}
		default:
			return invalid(field, "an entry has forms, or a stem or stems with a template")
		}
	}
	for i, name := range d.Guess {
		endings, ok := d.Templates[name]
		if !ok {
			return invalid(fmt.Sprintf(".guess[%d]", i), "no template named "+name)
		}
		t.guess = append(t.guess, endings)
	}
	if len(d.SlotHints) > 0 {
		t.hints = make(map[string]int, len(d.SlotHints))
		for word, slot := range d.SlotHints {
			if !validForm(word) || slot < 0 || slot >= d.Arity {
				return invalid(".slot_hints."+word, "a hint names a slot below arity")
			}
			t.hints[FoldForm(word)] = slot
		}
	}
	if len(d.Translit) > 0 {
		pairs := make([]string, 0, 2*len(d.Translit))
		for _, from := range slices.Sorted(maps.Keys(d.Translit)) {
			if from == "" || !utf8.ValidString(from) || !utf8.ValidString(d.Translit[from]) {
				return invalid(".translit", "invalid transliteration")
			}
			pairs = append(pairs, from, d.Translit[from])
		}
		t.translit = strings.NewReplacer(pairs...)
	}
	d.table = t
	return nil
}

// compileDatasets validates and compiles the datasets of one document.
func compileDatasets(sets map[string]*Dataset) error {
	for _, id := range slices.Sorted(maps.Keys(sets)) {
		if sets[id] == nil {
			return &ConfigError{Kind: ConfigErrorInvalidDataset, Field: "datasets." + id}
		}
		if err := sets[id].compile(id); err != nil {
			return err
		}
	}
	return nil
}

// DatasetRefs lists the datasets a rule refers to, sorted.
func (r Rule) DatasetRefs() []string {
	var refs []string
	add := func(id string) {
		if id != "" && !slices.Contains(refs, id) {
			refs = append(refs, id)
		}
	}
	add(r.Lexicon)
	if m := r.Mask; m != nil {
		add(m.Pool)
		add(m.Source)
		for _, s := range m.Types {
			add(s.Pool)
			add(s.Source)
		}
	}
	slices.Sort(refs)
	return refs
}

// Dataset returns a dataset the rule refers to, resolved by the catalog the
// rule belongs to; nil when the rule was not resolved or names no such set.
func (r Rule) Dataset(id string) *Table { return r.tables[id] }

// resolveDatasets binds the dataset references of a rule to their tables.
func resolveDatasets(r Rule, sets map[string]*Dataset) (Rule, error) {
	refs := r.DatasetRefs()
	r.tables = nil
	if len(refs) == 0 {
		return r, nil
	}
	r.tables = make(map[string]*Table, len(refs))
	for _, id := range refs {
		d, ok := sets[id]
		if !ok {
			return Rule{}, &ConfigError{Kind: ConfigErrorUnknownDataset, RuleID: r.ID, Detail: "no dataset named " + id}
		}
		r.tables[id] = d.Table()
	}
	return r, nil
}

// WithDatasets resolves the dataset references of a rule built outside a
// catalog, such as one decoded alone, against the datasets of c.
func (c Catalog) WithDatasets(r Rule) (Rule, error) { return resolveDatasets(r, c.Datasets) }
