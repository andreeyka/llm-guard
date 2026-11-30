package rulebundle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Source struct {
	Source           string `yaml:"source"`
	PublicKey        string `yaml:"public_key,omitempty"`
	InsecureUnsigned bool   `yaml:"insecure_unsigned,omitempty"`
}

func (s Source) location() (*url.URL, error) {
	if strings.TrimSpace(s.Source) == "" {
		return nil, errors.New("Укажите источник набора.")
	}
	if filepath.IsAbs(s.Source) && !strings.HasPrefix(s.Source, "//") {
		return nil, nil
	}
	u, err := url.Parse(s.Source)
	if err != nil {
		return nil, errors.New("Некорректный источник набора.")
	}
	if u.Scheme == "" && u.Host == "" {
		return nil, nil
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("Укажите HTTPS-адрес без учётных данных и фрагмента.")
	}
	return u, nil
}

func (s Source) Validate() error {
	u, err := s.location()
	if err != nil {
		return err
	}
	if s.InsecureUnsigned && u != nil {
		return errors.New("insecure_unsigned доступен только для локального файла.")
	}
	if s.PublicKey != "" || !s.InsecureUnsigned {
		_, err = publicKey(s.PublicKey)
	}
	return err
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("Размер файла превышает %d байт.", limit)
	}
	return data, nil
}

func ReadFile(name string, limit int64) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("Для %s требуется обычный файл.", name)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

func Fetch(ctx context.Context, client *http.Client, src Source, etag string) (*Artifact, error) {
	if err := src.Validate(); err != nil {
		return nil, err
	}
	u, _ := src.location()
	if u == nil {
		data, err := ReadFile(src.Source, MaxBytes)
		if err != nil {
			return nil, err
		}
		sig, err := ReadFile(src.Source+".sig", MaxSignatureBytes)
		if err != nil && !(errors.Is(err, os.ErrNotExist) && src.InsecureUnsigned) {
			return nil, err
		}
		return Verify(src, data, sig)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if client == nil {
		client = http.DefaultClient
	}
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("Недопустимое перенаправление при загрузке набора.")
		}
		if len(via) >= 10 {
			return errors.New("Слишком много перенаправлений при загрузке набора.")
		}
		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}
		return nil
	}
	data, tag, unchanged, err := download(ctx, &c, u, etag, MaxBytes)
	if err != nil || unchanged {
		return nil, err
	}
	u.Path += ".sig"
	if u.RawPath != "" {
		u.RawPath += ".sig"
	}
	sig, _, _, err := download(ctx, &c, u, "", MaxSignatureBytes)
	if err != nil {
		return nil, err
	}
	a, err := Verify(src, data, sig)
	if err != nil {
		return nil, err
	}
	a.ETag = tag
	return a, nil
}

func download(ctx context.Context, c *http.Client, u *url.URL, etag string, limit int64) (data []byte, tag string, unchanged bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", false, errors.New("Некорректный адрес набора.")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, err := c.Do(req)
	if err != nil {
		// The URL can carry a signed query.
		var e *url.Error
		if errors.As(err, &e) {
			err = e.Err
		}
		return nil, "", false, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotModified && etag != "" {
		return nil, etag, true, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, "", false, fmt.Errorf("При загрузке набора получен ответ HTTP %d.", res.StatusCode)
	}
	data, err = readLimited(res.Body, limit)
	return data, res.Header.Get("ETag"), false, err
}
