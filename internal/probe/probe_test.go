package probe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root", Organization: []string{"Recon Test CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &ca{cert: c, key: key, pool: pool}
}

// leaf issues a certificate; parent nil makes it self-signed.
func leaf(t *testing.T, parent *ca, names []string, from, to time.Time) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    from,
		NotAfter:     to,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func port(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	_, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

// testProber only allows 127.0.0.1 and resolves every name to `resolve`.
func testProber(roots *x509.CertPool, httpsPort, httpPort int, resolve map[string]netip.Addr) *Prober {
	p := New(Options{
		Root:    "example.test",
		Allow:   func(ip netip.Addr) bool { return ip == loopback },
		Roots:   roots,
		Timeout: 5 * time.Second,
		MaxBody: 1 << 20,
	})
	p.httpsPort, p.httpPort = httpsPort, httpPort
	p.look = func(_ context.Context, host string) ([]netip.Addr, error) {
		if ip, ok := resolve[host]; ok {
			return []netip.Addr{ip}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return p
}

func TestProbeHTTPSAndRedirect(t *testing.T) {
	root := newCA(t)
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<html><head><title>  Acme &amp; Co
		Portal </title><meta name="generator" content="WordPress 6.4"></head><body>hi</body></html>`))
	}))
	tlsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf(t, root, []string{"app.example.test", "new.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(20*24*time.Hour))}}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	tp := port(t, tlsSrv)

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://app.example.test:"+strconv.Itoa(tp)+"/", http.StatusMovedPermanently)
	}))
	defer plain.Close()

	p := testProber(root.pool, tp, port(t, plain), nil)
	res := p.Probe(context.Background(), "app.example.test", []netip.Addr{loopback})

	if res.HTTPS == nil || res.HTTPS.Status != 200 {
		t.Fatalf("https: %+v", res.HTTPS)
	}
	if res.HTTPS.Title != "Acme & Co Portal" {
		t.Errorf("title = %q", res.HTTPS.Title)
	}
	if res.HTTPS.Server != "nginx/1.25.3" || res.HTTPS.HSTS == "" {
		t.Errorf("headers: %+v", res.HTTPS)
	}
	var names []string
	for _, tc := range res.HTTPS.Tech {
		names = append(names, tc.Name)
	}
	if !slices.Contains(names, "Nginx") || !slices.Contains(names, "WordPress") {
		t.Errorf("tech = %v", names)
	}
	if res.HTTP == nil || res.HTTP.Status != 200 || len(res.HTTP.Redirects) != 1 || res.HTTP.Redirects[0].Status != 301 {
		t.Errorf("http redirect: %+v", res.HTTP)
	}
	if res.TLS == nil || !res.TLS.Valid || res.TLS.Problem != "" {
		t.Fatalf("tls: %+v", res.TLS)
	}
	if !slices.Contains(res.TLS.SANs, "new.example.test") || res.TLS.Key != "ECDSA P-256" || res.TLS.DaysLeft(time.Now()) > 20 {
		t.Errorf("tls details: %+v", res.TLS)
	}
	if !res.Reachable() || res.Primary() != res.HTTPS {
		t.Error("primary should be HTTPS")
	}
}

func TestTLSProblems(t *testing.T) {
	root := newCA(t)
	now := time.Now()
	cases := []struct {
		name  string
		cert  tls.Certificate
		host  string
		want  string
		valid bool
	}{
		{"valid", leaf(t, root, []string{"a.example.test"}, now.Add(-time.Hour), now.Add(time.Hour)), "a.example.test", "", true},
		{"wildcard", leaf(t, root, []string{"*.example.test"}, now.Add(-time.Hour), now.Add(time.Hour)), "b.example.test", "", true},
		{"expired", leaf(t, root, []string{"a.example.test"}, now.Add(-48*time.Hour), now.Add(-time.Hour)), "a.example.test", TLSExpired, false},
		{"future", leaf(t, root, []string{"a.example.test"}, now.Add(time.Hour), now.Add(48*time.Hour)), "a.example.test", TLSNotYetValid, false},
		{"mismatch", leaf(t, root, []string{"other.test"}, now.Add(-time.Hour), now.Add(time.Hour)), "a.example.test", TLSHostMismatch, false},
		{"selfsigned", leaf(t, nil, []string{"a.example.test"}, now.Add(-time.Hour), now.Add(time.Hour)), "a.example.test", TLSSelfSigned, false},
	}
	for _, c := range cases {
		x, _ := x509.ParseCertificate(c.cert.Certificate[0])
		cs := &tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, PeerCertificates: []*x509.Certificate{x}}
		info := inspectTLS(cs, c.host, now, root.pool)
		if info.Problem != c.want || info.Valid != c.valid {
			t.Errorf("%s: problem %q valid %v, want %q %v (%s)", c.name, info.Problem, info.Valid, c.want, c.valid, info.Detail)
		}
		if info.Version != "TLS 1.3" || info.Legacy {
			t.Errorf("%s: version %q legacy %v", c.name, info.Version, info.Legacy)
		}
	}
	// Untrusted: issued by a CA we do not trust.
	other := newCA(t)
	x, _ := x509.ParseCertificate(leaf(t, other, []string{"a.example.test"}, now.Add(-time.Hour), now.Add(time.Hour)).Certificate[0])
	info := inspectTLS(&tls.ConnectionState{Version: tls.VersionTLS11, PeerCertificates: []*x509.Certificate{x}}, "a.example.test", now, root.pool)
	if info.Problem != TLSUntrusted || !info.Legacy {
		t.Errorf("untrusted: %+v", info)
	}
}

func TestRedirectScope(t *testing.T) {
	var blockedHit atomic.Bool
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { blockedHit.Store(true) }))
	defer inside.Close()
	ip := port(t, inside)

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host[:strings.IndexByte(r.Host, ':')] {
		case "out.example.test":
			http.Redirect(w, r, "https://evil.org/login", http.StatusFound)
		case "rebind.example.test":
			// In scope, but resolves to an address the policy forbids.
			http.Redirect(w, r, "http://inside.example.test:"+strconv.Itoa(ip)+"/", http.StatusFound)
		}
	}))
	defer plain.Close()
	p := testProber(nil, 1, port(t, plain), map[string]netip.Addr{"inside.example.test": netip.MustParseAddr("127.0.0.2")})

	res := p.Probe(context.Background(), "out.example.test", []netip.Addr{loopback})
	if res.HTTP.Status != 302 || res.HTTP.OffScope != "https://evil.org/login" || len(res.HTTP.Redirects) != 0 {
		t.Errorf("out of scope: %+v", res.HTTP)
	}

	res = p.Probe(context.Background(), "rebind.example.test", []netip.Addr{loopback})
	if res.HTTP.Status != 0 || !strings.Contains(res.HTTP.Err, "blocked") {
		t.Errorf("rebind: %+v", res.HTTP)
	}
	if blockedHit.Load() {
		t.Fatal("request reached a blocked address")
	}
}

func TestSkipsWithoutPublicAddress(t *testing.T) {
	p := testProber(nil, 1, 1, nil)
	res := p.Probe(context.Background(), "x.example.test", []netip.Addr{netip.MustParseAddr("10.0.0.1")})
	if res.Skipped != "no public address" || res.Reachable() {
		t.Fatalf("got %+v", res)
	}
}

func TestPerIPConnectionCap(t *testing.T) {
	var active, peak atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := active.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		active.Add(-1)
		w.Write([]byte("ok"))
	})
	root := newCA(t)
	tlsSrv := httptest.NewUnstartedServer(h)
	tlsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf(t, root, []string{"*.example.test"}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))}}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	plain := httptest.NewServer(h)
	defer plain.Close()

	p := testProber(root.pool, port(t, tlsSrv), port(t, plain), nil)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.Probe(context.Background(), "h"+strconv.Itoa(i)+".example.test", []netip.Addr{loopback})
		}()
	}
	wg.Wait()
	if got := peak.Load(); got > 4 || got < 2 {
		t.Fatalf("peak concurrent requests to one IP = %d, want 2..4", got)
	}
}

func TestGzipBombIsCapped(t *testing.T) {
	var bomb bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&bomb, gzip.BestCompression)
	chunk := make([]byte, 1<<20)
	for i := 0; i < 100; i++ { // 100 MiB of zeros, about 100 KiB compressed
		zw.Write(chunk)
	}
	zw.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/html")
		w.Write(bomb.Bytes())
	}))
	defer plain.Close()
	p := testProber(nil, 1, port(t, plain), nil)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	res := p.Probe(context.Background(), "bomb.example.test", []netip.Addr{loopback})
	runtime.ReadMemStats(&after)

	if res.HTTP.BodyBytes != 1<<20 || !res.HTTP.Truncated {
		t.Fatalf("body %d truncated %v err %q", res.HTTP.BodyBytes, res.HTTP.Truncated, res.HTTP.Err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 64<<20 {
		t.Fatalf("allocated %d MiB reading a capped body", grew>>20)
	}
}

func TestExtractTitle(t *testing.T) {
	cases := []struct{ body, ct, want string }{
		{"<html><title>Hello</title></html>", "text/html", "Hello"},
		{"<title>\n  Multi\n  line\t</title>", "", "Multi line"},
		{"<TITLE>Upper</TITLE>", "text/html", "Upper"},
		{"<html><head><meta charset=\"windows-1252\"><title>Caf\xe9</title>", "text/html", "Café"},
		{"<title>x\x1b[2Jy</title>", "text/html", "x[2Jy"},
		{"<html><body>no title</body></html>", "text/html", ""},
		{"<svg><title>icon</title></svg><title>real</title>", "text/html", "icon"},
		{"<title>" + strings.Repeat("a", 500) + "</title>", "text/html", strings.Repeat("a", 200) + "…"},
	}
	for _, c := range cases {
		if got := extractTitle([]byte(c.body), c.ct); got != c.want {
			t.Errorf("extractTitle(%q) = %q want %q", c.body[:min(len(c.body), 40)], got, c.want)
		}
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts(" 8443, 8080 443,80,8080 ")
	if err != nil || !slices.Equal(got, []int{8080, 8443}) || FormatPorts(got) != "8080,8443" {
		t.Fatalf("got %v %v", got, err)
	}
	if p, err := ParsePorts(""); err != nil || p != nil {
		t.Errorf("empty: %v %v", p, err)
	}
	for _, bad := range []string{"0", "65536", "80-90", "x", "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
