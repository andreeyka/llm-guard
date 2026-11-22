package guard

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"io"
)

var errBodyLimit = errors.New("body exceeds configured limit")
var errUnknownEncoding = errors.New("unknown content encoding")

func decoder(encoding string, r io.Reader) (io.ReadCloser, error) {
	switch encoding {
	case "", "identity":
		return io.NopCloser(r), nil
	case "gzip":
		return gzip.NewReader(r)
	case "deflate":
		return zlib.NewReader(r)
	case "br":
		return io.NopCloser(brotli.NewReader(r)), nil
	case "zstd":
		d, e := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20))
		if e != nil {
			return nil, e
		}
		return d.IOReadCloser(), nil
	default:
		return nil, errUnknownEncoding
	}
}
func decode(body []byte, enc string, limit int64) ([]byte, error) {
	if int64(len(body)) > limit {
		return nil, errBodyLimit
	}
	if enc == "" || enc == "identity" {
		return body, nil
	}
	d, e := decoder(enc, bytes.NewReader(body))
	if e != nil && enc == "deflate" {
		d = flate.NewReader(bytes.NewReader(body))
		e = nil
	}
	if e != nil {
		return nil, e
	}
	defer d.Close()
	b, e := io.ReadAll(io.LimitReader(d, limit+1))
	if int64(len(b)) > limit {
		return nil, errBodyLimit
	}
	return b, e
}
func encode(body []byte, enc string) ([]byte, error) {
	var b bytes.Buffer
	var w io.WriteCloser
	var e error
	switch enc {
	case "", "identity":
		return body, nil
	case "gzip":
		w = gzip.NewWriter(&b)
	case "br":
		w = brotli.NewWriter(&b)
	case "deflate":
		w = zlib.NewWriter(&b)
	case "zstd":
		w, e = zstd.NewWriter(&b, zstd.WithEncoderConcurrency(1))
	default:
		return nil, errUnknownEncoding
	}
	if e != nil {
		return nil, e
	}
	if _, e = w.Write(body); e != nil {
		w.Close()
		return nil, e
	}
	if e = w.Close(); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}
