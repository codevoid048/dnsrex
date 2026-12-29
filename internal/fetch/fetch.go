// Package fetch is the single HTTP client used by every data source. It adds
// connect-time IP policy, size caps, retries with backoff, per-host rate
// limiting and a small on-disk response cache.
package fetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/codevoid048/dnsrex/internal/netsafe"
)

// DefaultMaxBytes caps a response body when the caller does not set one.
const DefaultMaxBytes = 32 << 20

// StatusError is returned for non-2xx responses.
type StatusError struct {
	Code int
	URL  string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("http %d from %s", e.Code, e.URL)
}

// Options configures a Client.
type Options struct {
	Allow     netsafe.Policy // nil means public addresses only
	CacheDir  string         // empty disables the cache
	CacheTTL  time.Duration
	UserAgent string
	Retries   int // extra attempts after the first
	// Logf receives retry and rate-limit notices. Optional.
	Logf func(format string, args ...any)
}

// Request holds per-call options.
type Request struct {
	URL      string
	Headers  map[string]string
	Body     []byte // sent as a POST when set; only for lookups that are safe to repeat
	MaxBytes int64
	NoCache  bool
	Retries  int // overrides Options.Retries when > 0
}

// Client is safe for concurrent use.
type Client struct {
	http  *http.Client
	opt   Options
	mu    sync.Mutex
	rates map[string]*rate.Limiter
	sleep func(ctx context.Context, d time.Duration) error
}

// New builds a Client.
func New(opt Options) *Client {
	if opt.UserAgent == "" {
		opt.UserAgent = "dnsrex"
	}
	if opt.CacheTTL == 0 {
		opt.CacheTTL = time.Hour
	}
	dialer := netsafe.Dialer(opt.Allow, 10*time.Second)
	tr := &http.Transport{
		Proxy:                 nil, // a proxy would bypass the IP policy
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
	}
	return &Client{
		http: &http.Client{
			Transport: tr,
			// A ceiling per request, not per scan: large crt.sh answers can
			// take minutes, but a stalled connection must not hang forever.
			Timeout: 10 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
					return errors.New("refusing https to http redirect")
				}
				return nil
			},
		},
		opt:   opt,
		rates: map[string]*rate.Limiter{},
		sleep: sleepCtx,
	}
}

// SetHostRate limits requests to host. Unlisted hosts are not limited.
func (c *Client) SetHostRate(host string, every time.Duration, burst int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rates[host] = rate.NewLimiter(rate.Every(every), burst)
}

func (c *Client) limiter(host string) *rate.Limiter {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rates[host]
}

// Get fetches r.URL and returns the body. It retries transient failures and
// serves fresh cache entries without touching the network.
func (c *Client) Get(ctx context.Context, r Request) ([]byte, error) {
	u, err := url.Parse(r.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("fetch: invalid url %q", r.URL)
	}
	if r.MaxBytes <= 0 {
		r.MaxBytes = DefaultMaxBytes
	}
	useCache := c.opt.CacheDir != "" && !r.NoCache
	cacheKey := r.URL
	if r.Body != nil {
		cacheKey += "\x00" + string(r.Body)
	}
	if useCache {
		if b, ok := c.cacheGet(cacheKey); ok {
			return b, nil
		}
	}

	retries := c.opt.Retries
	if r.Retries > 0 {
		retries = r.Retries
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			wait := backoff(attempt)
			var se *retryAfterError
			if errors.As(lastErr, &se) && se.after > wait {
				wait = se.after
			}
			c.logf("retry %d/%d for %s in %s: %v", attempt, retries, u.Host, wait.Round(100*time.Millisecond), lastErr)
			if err := c.sleep(ctx, wait); err != nil {
				return nil, err
			}
		}
		if lim := c.limiter(u.Host); lim != nil {
			if err := lim.Wait(ctx); err != nil {
				return nil, err
			}
		}
		b, err := c.do(ctx, r)
		if err == nil {
			if useCache {
				c.cachePut(cacheKey, b)
			}
			return b, nil
		}
		lastErr = err
		if !retryable(ctx, err) {
			break
		}
	}
	return nil, unwrapRetryAfter(lastErr)
}

func (c *Client) do(ctx context.Context, r Request) ([]byte, error) {
	method, body := http.MethodGet, io.Reader(nil)
	if r.Body != nil {
		method, body = http.MethodPost, bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.URL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.opt.UserAgent)
	req.Header.Set("Accept", "application/json")
	for k, v := range r.Headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		se := &StatusError{Code: resp.StatusCode, URL: redact(r.URL)}
		if after := parseRetryAfter(resp.Header.Get("Retry-After")); after > 0 {
			return nil, &retryAfterError{StatusError: se, after: after}
		}
		return nil, se
	}
	if resp.ContentLength > r.MaxBytes {
		return nil, netsafe.ErrTooLarge
	}
	return io.ReadAll(netsafe.LimitReader(resp.Body, r.MaxBytes))
}

type retryAfterError struct {
	*StatusError
	after time.Duration
}

func (e *retryAfterError) Unwrap() error { return e.StatusError }

func unwrapRetryAfter(err error) error {
	var ra *retryAfterError
	if errors.As(err, &ra) {
		return ra.StatusError
	}
	return err
}

func retryable(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, netsafe.ErrBlocked) || errors.Is(err, netsafe.ErrTooLarge) {
		return false
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.Code == http.StatusTooManyRequests || (se.Code >= 500 && se.Code <= 504)
	}
	return true // network level errors
}

func backoff(attempt int) time.Duration {
	d := time.Second << (attempt - 1)
	if d > 15*time.Second {
		d = 15 * time.Second
	}
	return d + time.Duration(rand.Int64N(int64(d/2)+1))
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	var d time.Duration
	if s, err := strconv.Atoi(v); err == nil {
		d = time.Duration(s) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = time.Until(t)
	}
	if d > 60*time.Second {
		d = 60 * time.Second // never let a server park us for long
	}
	if d < 0 {
		return 0
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// redact drops the query string so API keys passed as parameters never
// reach logs or error messages.
func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid-url"
	}
	u.RawQuery = ""
	return u.String()
}

func (c *Client) logf(format string, args ...any) {
	if c.opt.Logf != nil {
		c.opt.Logf(format, args...)
	}
}

func (c *Client) cachePath(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return filepath.Join(c.opt.CacheDir, hex.EncodeToString(sum[:]))
}

func (c *Client) cacheGet(rawURL string) ([]byte, bool) {
	p := c.cachePath(rawURL)
	st, err := os.Stat(p)
	if err != nil || time.Since(st.ModTime()) > c.opt.CacheTTL {
		return nil, false
	}
	b, err := os.ReadFile(p)
	return b, err == nil
}

func (c *Client) cachePut(rawURL string, b []byte) {
	if err := os.MkdirAll(c.opt.CacheDir, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(c.opt.CacheDir, ".tmp-*")
	if err != nil {
		return
	}
	_, werr := f.Write(b)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(f.Name())
		return
	}
	if err := os.Rename(f.Name(), c.cachePath(rawURL)); err != nil {
		_ = os.Remove(f.Name())
	}
}
