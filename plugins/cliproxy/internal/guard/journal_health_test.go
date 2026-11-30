package guard

import "testing"

type unhealthyJournal struct{ countingJournal }

func (*unhealthyJournal) MaintenanceError() string { return "authentication_failed" }
func TestJournalMaintenanceStatus(t *testing.T) {
	p := New(Options{})
	p.journal = &unhealthyJournal{}
	st := p.journalStatus(Config{})
	if !st.Open || st.MaintenanceError != "authentication_failed" {
		t.Fatalf("%+v", st)
	}
}
