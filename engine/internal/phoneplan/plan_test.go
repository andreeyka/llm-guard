package phoneplan

import (
	"strings"
	"testing"
)

func TestConfiguredDestinations(t *testing.T) {
	p, _, err := Parse(map[string]string{Countries: "+81:3########,+49:30########", DomesticCode: "+81"})
	if err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]string{
		"03 1234 5678": "+4930", "+81 3 1234 5678": "+4930",
		"0049 30 12345678": "+813",
	} {
		if got := p.Render(input, [32]byte{}); !strings.HasPrefix(got, want) {
			t.Errorf("%q rendered as %q, want prefix %s", input, got, want)
		}
	}
}
