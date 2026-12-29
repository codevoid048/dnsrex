// Package probe makes one HTTPS and one HTTP request to a discovered host
// and records what it serves: status, redirects, title, headers,
// technologies and the TLS certificate.
//
// Connections go to the IPs the engine already resolved (pinned), the
// hostname is only used for SNI and the Host header. Every dial is checked
// against the netsafe policy, and at most PerIP connections are open to any
// single address so shared CDN IPs are not hammered.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/codevoid048/dnsrex/internal/netsafe"
)

// Options configures a Prober.
type Options struct {
	Root      string         // scan root, redirects outside it are not followed
	Allow     netsafe.Policy // nil means public addresses only
	PerIP     int            // max concurrent connections per address, default 4
	Timeout   time.Duration  // per request, default 15s
	MaxBody   int64          // bytes read per response after decompression, default 1 MiB
	Ports     []int          // extra ports beyond 443 and 80
	UserAgent string
	Roots     *x509.CertPool // trust store for verification; nil means system roots
}

// Prober is safe for concurrent use.
type Prober struct {
	opt   Options
	tr    *http.Transport
	dial  *net.Dialer
	look  func(ctx context.Context, host string) ([]netip.Addr, error)
	mu    sync.Mutex
	slots map[netip.Addr]chan struct{}

	httpsPort, httpPort int            // 443 and 80; tests point them at local servers
	hostRe              *regexp.Regexp // in-scope host names inside responses
}

// New builds a Prober.
func New(opt Options) *Prober {
	if opt.Allow == nil {
		opt.Allow = netsafe.DefaultPolicy
	}
	if opt.PerIP <= 0 {
		opt.PerIP = 4
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 15 * time.Second
	}
	if opt.MaxBody <= 0 {
		opt.MaxBody = 1 << 20
	}
	if opt.UserAgent == "" {
		opt.UserAgent = "dnsrex"
	}
	p := &Prober{
		opt:       opt,
		dial:      netsafe.Dialer(opt.Allow, 5*time.Second),
		slots:     map[netip.Addr]chan struct{}{},
		httpsPort: 443,
		httpPort:  80,
		look: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
	if opt.Root != "" {
		p.hostRe = regexp.MustCompile(`(?i)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+` + regexp.QuoteMeta(opt.Root) + `\b`)
	}
	p.tr = &http.Transport{
		Proxy:                 nil,
		DialContext:           p.dialContext,
		DisableKeepAlives:     true, // one request per connection keeps the per-IP cap exact
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			// Inspection, not trust: the handshake completes so the
			// certificate can be recorded, then it is verified explicitly
			// in inspectTLS. Nothing sensitive is ever sent.
			InsecureSkipVerify: true, //nolint:gosec
			MinVersion:         tls.VersionTLS10,
		},
	}
	return p
}

// Result is everything learnt about one host.
type Result struct {
	HTTPS   *Response   `json:"https,omitempty"`
	HTTP    *Response   `json:"http,omitempty"`
	Extra   []*Response `json:"extra,omitempty"`
	TLS     *TLSInfo    `json:"tls,omitempty"`
	Skipped string      `json:"skipped,omitempty"`
}

// Reachable reports whether any request got an HTTP response.
func (r *Result) Reachable() bool {
	if r == nil {
		return false
	}
	for _, x := range r.All() {
		if x.Status > 0 {
			return true
		}
	}
	return false
}

// All returns every response, HTTPS first.
func (r *Result) All() []*Response {
	if r == nil {
		return nil
	}
	var out []*Response
	for _, x := range append([]*Response{r.HTTPS, r.HTTP}, r.Extra...) {
		if x != nil {
			out = append(out, x)
		}
	}
	return out
}

// Primary is the response to show first: HTTPS if it answered, else HTTP,
// else the first extra port that answered.
func (r *Result) Primary() *Response {
	for _, x := range r.All() {
		if x.Status > 0 {
			return x
		}
	}
	return nil
}

type pinKey struct{}

type pin struct {
	host string
	ips  []netip.Addr
}

// Allowed reports whether the prober may connect to ip.
func (p *Prober) Allowed(ip netip.Addr) bool { return p.opt.Allow(ip.Unmap()) }

func hostURL(scheme, host string, port, def int) string {
	if port == def {
		return scheme + "://" + host + "/"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
}

// Probe requests https://host/ and http://host/ (plus extra ports) using
// the given resolved addresses.
func (p *Prober) Probe(ctx context.Context, host string, ips []netip.Addr) *Result {
	var public []netip.Addr
	for _, ip := range ips {
		if p.opt.Allow(ip) {
			public = append(public, ip)
		}
	}
	if len(public) == 0 {
		return &Result{Skipped: "no public address"}
	}
	ctx = context.WithValue(ctx, pinKey{}, pin{host: host, ips: public})

	res := &Result{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	wg.Add(2)
	go func() {
		defer wg.Done()
		r, cs := p.fetch(ctx, hostURL("https", host, p.httpsPort, 443))
		mu.Lock()
		res.HTTPS = r
		if cs != nil {
			res.TLS = inspectTLS(cs, host, time.Now(), p.opt.Roots)
		}
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		r, _ := p.fetch(ctx, hostURL("http", host, p.httpPort, 80))
		mu.Lock()
		res.HTTP = r
		mu.Unlock()
	}()
	for _, port := range p.opt.Ports {
		if port == 80 || port == 443 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			hp := net.JoinHostPort(host, strconv.Itoa(port))
			r, _ := p.fetch(ctx, "https://"+hp+"/")
			if r.Status == 0 {
				r, _ = p.fetch(ctx, "http://"+hp+"/")
			}
			mu.Lock()
			res.Extra = append(res.Extra, r)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return res
}

// dialContext dials pinned IPs for the probed host and freshly resolved
// IPs for redirect targets, honouring the per-IP connection cap.
func (p *Prober) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if pn, ok := ctx.Value(pinKey{}).(pin); ok && pn.host == host {
		ips = pn.ips
	} else if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = p.look(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	var lastErr error = fmt.Errorf("%w: no usable address for %s", netsafe.ErrBlocked, host)
	for _, ip := range ips {
		ip = ip.Unmap()
		if !p.opt.Allow(ip) {
			continue
		}
		release, err := p.acquire(ctx, ip)
		if err != nil {
			return nil, err
		}
		c, err := p.dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err != nil {
			release()
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		return &slotConn{Conn: c, release: release}, nil
	}
	return nil, lastErr
}

func (p *Prober) acquire(ctx context.Context, ip netip.Addr) (func(), error) {
	p.mu.Lock()
	ch, ok := p.slots[ip]
	if !ok {
		ch = make(chan struct{}, p.opt.PerIP)
		p.slots[ip] = ch
	}
	p.mu.Unlock()
	select {
	case ch <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-ch }) }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type slotConn struct {
	net.Conn
	release func()
}

func (c *slotConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// errText turns a client error into a short, stable description.
func errText(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, netsafe.ErrBlocked):
		return "blocked: non-public address"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		return oe.Op + ": " + oe.Err.Error()
	}
	return err.Error()
}
