package proxy

import (
	"io"
	"net/http"
)

// deliveryWriter distinguishes bytes accepted by Write from bytes flushed downstream.
type deliveryWriter struct {
	http.ResponseWriter
	written, confirmed int64
	complete           bool
}

func (w *deliveryWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *deliveryWriter) Write(p []byte) (int, error) {
	n, e := w.ResponseWriter.Write(p)
	w.written += int64(n)
	if n != len(p) && e == nil {
		e = io.ErrShortWrite
	}
	return n, e
}

func (w *deliveryWriter) FlushError() error {
	if err := http.NewResponseController(w.ResponseWriter).Flush(); err != nil {
		return err
	}
	w.confirmed = w.written
	return nil
}
