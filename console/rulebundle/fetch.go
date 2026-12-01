package rulebundle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/andreeyka/llm-guard/console/egress"
)

type Source struct {
	Source           string `yaml:"source"`
	PublicKey        string `yaml:"public_key,omitempty"`
	InsecureUnsigned bool   `yaml:"insecure_unsigned,omitempty"`
	PrivateNetwork   bool   `yaml:"private_network,omitempty"`
	EnvironmentProxy bool   `yaml:"environment_proxy,omitempty"`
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
	f, err := openRegular(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

func checkRegular(f *os.File) (*os.File, error) {
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("Для %s требуется обычный файл.", f.Name())
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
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
		client = newClient(src, egress.Control(nil))
		defer client.CloseIdleConnections()
	}
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := checkRedirect(req, via); err != nil {
			return err
		}
		if client.CheckRedirect != nil {
			if err := client.CheckRedirect(req, via); err != nil {
				return err
			}
		}
		return checkRedirect(req, via)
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

// newClient connects directly unless the source explicitly trusts an environment
// proxy to enforce destination policy. Only the selected proxy authority is
// trusted; direct connections, including NO_PROXY, retain destination checks.
func newClient(src Source, control func(string, string, syscall.RawConn) error) *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if !src.PrivateNetwork {
		dialer.Control = control
	}
	transport := &http.Transport{
		DialContext: dialer.DialContext, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second,
		MaxIdleConns: 100, ExpectContinueTimeout: time.Second,
	}
	if src.EnvironmentProxy {
		transport.Proxy = http.ProxyFromEnvironment
		if u, err := src.location(); err == nil && u != nil {
			if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); err == nil && proxy != nil {
				port := proxy.Port()
				if port == "" {
					switch proxy.Scheme {
					case "https":
						port = "443"
					case "socks5", "socks5h":
						port = "1080"
					default:
						port = "80"
					}
				}
				proxyAddress := net.JoinHostPort(proxy.Hostname(), port)
				proxyDialer := *dialer
				proxyDialer.Control = nil
				transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
					if address == proxyAddress {
						return proxyDialer.DialContext(ctx, network, address)
					}
					return dialer.DialContext(ctx, network, address)
				}
			}
		}
	}
	return &http.Client{Transport: transport, CheckRedirect: checkRedirect}
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Fragment != "" {
		return errors.New("Недопустимое перенаправление при загрузке набора.")
	}
	if len(via) > 5 {
		return errors.New("Слишком много перенаправлений при загрузке набора.")
	}
	// Once a chain leaves the original authority, never forward its credentials,
	// even if a later redirect returns to it.
	for _, previous := range via {
		if !strings.EqualFold(req.URL.Host, previous.URL.Host) {
			req.Header.Del("Authorization")
			break
		}
	}
	return nil
}
