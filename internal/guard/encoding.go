package guard

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

var errBodyLimit = errors.New("body exceeds configured limit")
var errUnknownEncoding = errors.New("unknown content encoding")

const maxCodings = 3

// codings returns the content coding stack in application order, combining
// every field and normalizing aliases, case and identity members.
func codings(h http.Header) ([]string, error) {
	var cs []string
	for _, field := range h.Values("Content-Encoding") {
		for part := range strings.SplitSeq(field, ",") {
			c := strings.ToLower(strings.TrimSpace(part))
			switch c {
			case "", "identity":
				continue
			case "x-gzip":
				c = "gzip"
			case "gzip", "deflate", "br", "zstd":
			default:
				return nil, errUnknownEncoding
			}
			cs = append(cs, c)
			if len(cs) > maxCodings {
				return nil, errUnknownEncoding
			}
		}
	}
	return cs, nil
}

func setCodings(h http.Header, cs []string) {
	if len(cs) == 0 {
		h.Del("Content-Encoding")
	} else {
		h.Set("Content-Encoding", strings.Join(cs, ", "))
	}
}

func decoder(encoding string, r io.Reader) (io.ReadCloser, error) {
	switch encoding {
	case "", "identity":
		return io.NopCloser(r), nil
	case "gzip":
		return gzip.NewReader(r)
	case "deflate":
		var initial bytes.Buffer
		src := &prefixReader{src: r, prefix: &initial}
		d, err := zlib.NewReader(src)
		src.prefix = nil
		if errors.Is(err, zlib.ErrHeader) {
			return flate.NewReader(io.MultiReader(&initial, r)), nil
		}
		return d, err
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
func decode(body []byte, cs []string, limit int64) ([]byte, error) {
	if int64(len(body)) > limit {
		return nil, errBodyLimit
	}
	for i := len(cs) - 1; i >= 0; i-- {
		d, err := decoder(cs[i], bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		body, err = io.ReadAll(io.LimitReader(d, limit+1))
		d.Close()
		if int64(len(body)) > limit {
			return nil, errBodyLimit
		}
		if err != nil {
			return nil, err
		}
	}
	return body, nil
}
func encode(body []byte, cs []string) ([]byte, error) {
	for _, c := range cs {
		var err error
		body, err = encodeLayer(body, c)
		if err != nil {
			return nil, err
		}
	}
	return body, nil
}

func encodeLayer(body []byte, enc string) ([]byte, error) {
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
