package engine_test

import (
	"errors"
	"io/fs"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine"
)

// TestContractDefaultBudget keeps the defaults table of docs/engine/contract.md
// equal to DefaultBudget: every field of BudgetPolicy has exactly one row, and
// the row states its value. The document lives outside the module, so a
// module copy without the repository skips the test.
func TestContractDefaultBudget(t *testing.T) {
	doc, err := os.ReadFile("../docs/engine/contract.md")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("docs/engine/contract.md is not next to the module")
	}
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(doc), "<!-- defaults:begin -->")
	table, _, ok2 := strings.Cut(table, "<!-- defaults:end -->")
	if !ok || !ok2 {
		t.Fatal("the defaults table markers are missing")
	}
	rows := map[string]string{}
	for line := range strings.Lines(table) {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) != 2 {
			continue
		}
		name, value := strings.TrimSpace(cells[0]), strings.TrimSpace(cells[1])
		if name == "Field" || strings.HasPrefix(name, "---") {
			continue
		}
		if _, dup := rows[name]; dup {
			t.Errorf("row %s repeats", name)
		}
		rows[name] = value
	}

	b := reflect.ValueOf(engine.DefaultBudget())
	for i := range b.NumField() {
		name, field := b.Type().Field(i).Name, b.Field(i)
		value, ok := rows[name]
		if !ok {
			t.Errorf("no row for %s", name)
			continue
		}
		delete(rows, name)
		bytes := strings.HasSuffix(name, "Bytes")
		var want string
		switch v := field.Interface().(type) {
		case engine.ScalingLimit:
			want = "base " + size(v.Base, bytes) + ", per_kib " + size(v.PerKiB, bytes) + ", hard_cap " + size(v.HardCap, bytes)
		default:
			want = size(uint64(field.Convert(reflect.TypeFor[int64]()).Int()), bytes)
		}
		if value != want {
			t.Errorf("%s: the contract says %q, DefaultBudget is %q", name, value, want)
		}
	}
	for name := range rows {
		t.Errorf("row %s is not a field of BudgetPolicy", name)
	}
}

// size writes a value the way the contract does: whole MiB and KiB for byte
// counts, whole Ki for other counters from 64 Ki up, plain digits otherwise.
func size(n uint64, bytes bool) string {
	switch {
	case bytes && n >= 1<<20 && n%(1<<20) == 0:
		return strconv.FormatUint(n>>20, 10) + " MiB"
	case bytes && n >= 1<<10 && n%(1<<10) == 0:
		return strconv.FormatUint(n>>10, 10) + " KiB"
	case !bytes && n >= 64<<10 && n%(1<<10) == 0:
		return strconv.FormatUint(n>>10, 10) + " Ki"
	}
	return strconv.FormatUint(n, 10)
}
