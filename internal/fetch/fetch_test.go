package fetch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/netsafe"
)

func noSleep(context.Context, time.Duration) error { return nil }

// allowOnly permits exactly one address so tests can prove that a redirect
// to anything else is refused at connect time.
func allowOnly(addr string) netsafe.Policy {
	want := netip.MustParseAddr(addr)
	return func(ip netip.Addr) bool { return ip.Unmap() == want }
}

func TestDefaultPolicyBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("[]")) }))
	defer srv.Close()
	c := New(Options{})
	_, err := c.Get(context.Background(), Request{URL: srv.URL})
	if !errors.Is(err, netsafe.ErrBlocked) {
		t.Fatalf("got %v, want ErrBlocked", err)
	}
}

func TestRedirectToBlockedAddress(t *testing.T) {
	// Target listens on 127.0.0.1 too, but the policy only allows the
	// first hop, so the redirect is refused when dialled. Using the
	// hostname "localhost" exercises resolution before the check.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("secret")) }))
	defer target.Close()
	port := target.URL[strings.LastIndexByte(target.URL, ':')+1:]

	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.2:"+port+"/", http.StatusFound)
	}))
	defer first.Close()

	c := New(Options{Allow: allowOnly("127.0.0.1")})
	_, err := c.Get(context.Background(), Request{URL: first.URL})
	if !errors.Is(err, netsafe.ErrBlocked) {
		t.Fatalf("got %v, want ErrBlocked", err)
	}
}

func TestSizeCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(strings.Repeat("x", 2048)))
	}))
	defer srv.Close()
	c := New(Options{Allow: allowOnly("127.0.0.1")})
	_, err := c.Get(context.Background(), Request{URL: srv.URL, MaxBytes: 1024})
	if !errors.Is(err, netsafe.ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

func TestRetryOn502ThenSuccess(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c := New(Options{Allow: allowOnly("127.0.0.1"), Retries: 3})
	c.sleep = noSleep
	b, err := c.Get(context.Background(), Request{URL: srv.URL})
	if err != nil || string(b) != "ok" || hits.Load() != 3 {
		t.Fatalf("got %q %v after %d hits", b, err, hits.Load())
	}
}

func TestNoRetryOn404(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	c := New(Options{Allow: allowOnly("127.0.0.1"), Retries: 3})
	c.sleep = noSleep
	_, err := c.Get(context.Background(), Request{URL: srv.URL + "/?key=SECRET"})
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 404 || hits.Load() != 1 {
		t.Fatalf("got %v after %d hits", err, hits.Load())
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error leaks query string: %v", err)
	}
}

func TestCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Write([]byte("cached"))
	}))
	defer srv.Close()
	c := New(Options{Allow: allowOnly("127.0.0.1"), CacheDir: t.TempDir()})
	for i := 0; i < 3; i++ {
		b, err := c.Get(context.Background(), Request{URL: srv.URL})
		if err != nil || string(b) != "cached" {
			t.Fatal(b, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("server hit %d times, want 1", hits.Load())
	}
}

func TestRejectsBadURL(t *testing.T) {
	c := New(Options{})
	for _, u := range []string{"file:///etc/passwd", "ftp://x", "://", "http://"} {
		if _, err := c.Get(context.Background(), Request{URL: u}); err == nil {
			t.Errorf("Get(%q) succeeded", u)
		}
	}
}

func TestRequestRetriesOverride(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) < 6 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c := New(Options{Allow: allowOnly("127.0.0.1"), Retries: 2})
	c.sleep = noSleep
	if _, err := c.Get(context.Background(), Request{URL: srv.URL, NoCache: true}); err == nil {
		t.Fatal("client default of 2 retries should give up before the 6th try")
	}
	hits.Store(0)
	b, err := c.Get(context.Background(), Request{URL: srv.URL, NoCache: true, Retries: 6})
	if err != nil || string(b) != "ok" || hits.Load() != 6 {
		t.Fatalf("got %q %v after %d hits", b, err, hits.Load())
	}
}

func TestPostBodyAndCacheKey(t *testing.T) {
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		methods = append(methods, r.Method)
		w.Write([]byte("echo:" + string(b)))
	}))
	defer srv.Close()
	c := New(Options{Allow: allowOnly("127.0.0.1"), CacheDir: t.TempDir()})
	ctx := context.Background()
	a, err := c.Get(ctx, Request{URL: srv.URL, Body: []byte(`{"page":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := c.Get(ctx, Request{URL: srv.URL, Body: []byte(`{"page":2}`)})
	again, _ := c.Get(ctx, Request{URL: srv.URL, Body: []byte(`{"page":1}`)})
	if string(a) != `echo:{"page":1}` || string(b) != `echo:{"page":2}` {
		t.Fatalf("bodies mixed up: %q %q", a, b)
	}
	if string(again) != string(a) || len(methods) != 2 {
		t.Fatalf("same body should come from the cache: %d requests, %q", len(methods), again)
	}
	for _, m := range methods {
		if m != http.MethodPost {
			t.Fatalf("method %s, want POST", m)
		}
	}
}
