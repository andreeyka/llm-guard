package proxy

import (
	"errors"
	"net/http/httptest"
	"testing"
)

type breakFlush struct {
	*httptest.ResponseRecorder
	fail bool
}

func (b *breakFlush) FlushError() error {
	if b.fail {
		return errors.New("synthetic interruption")
	}
	return nil
}
func TestDeliveryConfirmsFlushedBytes(t *testing.T) {
	res := &breakFlush{ResponseRecorder: httptest.NewRecorder()}
	w := &deliveryWriter{ResponseWriter: res}
	w.Write([]byte("one"))
	if w.confirmed != 0 {
		t.Fatalf("unflushed bytes counted: %d", w.confirmed)
	}
	if e := w.FlushError(); e != nil || w.confirmed != 3 {
		t.Fatal(e, w.confirmed)
	}
	res.fail = true
	w.Write([]byte("two"))
	if e := w.FlushError(); e == nil || w.confirmed != 3 {
		t.Fatal(e, w.confirmed)
	}
}
