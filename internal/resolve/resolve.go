// Package resolve performs DNS lookups directly with miekg/dns so the
// engine can tell NXDOMAIN, NODATA, SERVFAIL and timeouts apart, pick its
// own resolvers and control query rate.
package resolve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/time/rate"

	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// Status is the outcome of resolving a host.
type Status string

const (
	StatusPending  Status = "pending"
	StatusResolved Status = "resolved"
	StatusNXDomain Status = "nxdomain"
	StatusNoData   Status = "nodata"
	StatusServFail Status = "servfail"
	StatusRefused  Status = "refused"
	StatusTimeout  Status = "timeout"
	StatusError    Status = "error"
)

// Options configures a Resolver.
type Options struct {
	Servers  []string // host or host:port; empty means /etc/resolv.conf
	Timeout  time.Duration
	Attempts int
	QPS      int
}

// Resolver is safe for concurrent use.
type Resolver struct {
	servers  []string
	udp, tcp *dns.Client
	attempts int
	limiter  *rate.Limiter
	next     atomic.Uint32
}

// New builds a Resolver.
func New(opt Options) (*Resolver, error) {
	servers := opt.Servers
	if len(servers) == 0 {
		cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
		if err != nil {
			return nil, fmt.Errorf("read resolv.conf: %w", err)
		}
		servers = cfg.Servers
	}
	var norm []string
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		norm = append(norm, s)
	}
	if len(norm) == 0 {
		return nil, errors.New("no DNS servers configured")
	}
	if opt.Timeout == 0 {
		opt.Timeout = 3 * time.Second
	}
	if opt.Attempts == 0 {
		opt.Attempts = 3
	}
	if opt.QPS == 0 {
		opt.QPS = 300
	}
	return &Resolver{
		servers:  norm,
		udp:      &dns.Client{Net: "udp", Timeout: opt.Timeout},
		tcp:      &dns.Client{Net: "tcp", Timeout: opt.Timeout},
		attempts: opt.Attempts,
		limiter:  rate.NewLimiter(rate.Limit(opt.QPS), max(1, opt.QPS/5)),
	}, nil
}

// Servers returns the resolvers in use.
func (r *Resolver) Servers() []string { return append([]string(nil), r.servers...) }

// Exchange sends one question, rotating servers on timeout, SERVFAIL and
// REFUSED, and retrying over TCP when a UDP answer is truncated.
func (r *Resolver) Exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	return r.exchange(ctx, name, qtype, false)
}

// ExchangeDNSSEC is Exchange with the DNSSEC OK bit set, so the answer
// carries denial records (NSEC) when the zone is signed.
func (r *Resolver) ExchangeDNSSEC(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	return r.exchange(ctx, name, qtype, true)
}

func (r *Resolver) exchange(ctx context.Context, name string, qtype uint16, do bool) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = true
	q.SetEdns0(1232, do)

	var last *dns.Msg
	var lastErr error
	for i := 0; i < r.attempts; i++ {
		if err := r.limiter.Wait(ctx); err != nil {
			return nil, err
		}
		srv := r.servers[int(r.next.Add(1))%len(r.servers)]
		q.Id = dns.Id()
		resp, _, err := r.udp.ExchangeContext(ctx, q, srv)
		if err == nil && resp.Truncated {
			resp, _, err = r.tcp.ExchangeContext(ctx, q, srv)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			lastErr = err
			continue
		}
		last, lastErr = resp, nil
		if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
			continue
		}
		return resp, nil
	}
	if last != nil {
		return last, nil
	}
	return nil, lastErr
}

// Host is the address resolution result for one name.
type Host struct {
	Status   Status       `json:"status"`
	CNAMEs   []string     `json:"cnames,omitempty"` // chain in order
	IPv4     []netip.Addr `json:"ipv4,omitempty"`
	IPv6     []netip.Addr `json:"ipv6,omitempty"`
	Dangling bool         `json:"dangling_cname,omitempty"` // CNAME to a name that does not exist
	Err      string       `json:"error,omitempty"`
}

// LookupHost resolves A and AAAA in parallel.
func (r *Resolver) LookupHost(ctx context.Context, name string) Host {
	var a, aaaa *dns.Msg
	var errA, errAAAA error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a, errA = r.Exchange(ctx, name, dns.TypeA) }()
	go func() { defer wg.Done(); aaaa, errAAAA = r.Exchange(ctx, name, dns.TypeAAAA) }()
	wg.Wait()

	var h Host
	for _, m := range []*dns.Msg{a, aaaa} {
		if m == nil {
			continue
		}
		if len(h.CNAMEs) == 0 {
			h.CNAMEs = cnameChain(name, m.Answer)
		}
		for _, rr := range m.Answer {
			switch v := rr.(type) {
			case *dns.A:
				if ip, ok := netip.AddrFromSlice(v.A.To4()); ok {
					h.IPv4 = appendUnique(h.IPv4, ip)
				}
			case *dns.AAAA:
				if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
					h.IPv6 = appendUnique(h.IPv6, ip)
				}
			}
		}
	}
	switch {
	case len(h.IPv4)+len(h.IPv6) > 0:
		h.Status = StatusResolved
	case a != nil && a.Rcode == dns.RcodeNameError:
		h.Status = StatusNXDomain
		h.Dangling = len(h.CNAMEs) > 0
	case a != nil && a.Rcode == dns.RcodeSuccess:
		h.Status = StatusNoData
	case a != nil && a.Rcode == dns.RcodeServerFailure:
		h.Status = StatusServFail
	case a != nil && a.Rcode == dns.RcodeRefused:
		h.Status = StatusRefused
	case isTimeout(errA) || isTimeout(errAAAA):
		h.Status = StatusTimeout
	default:
		h.Status = StatusError
		if errA != nil {
			h.Err = textsafe.Clean(errA.Error(), 200)
		}
	}
	return h
}

func isTimeout(err error) bool {
	var ne net.Error
	return err != nil && (errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded))
}

func appendUnique(s []netip.Addr, ip netip.Addr) []netip.Addr {
	for _, x := range s {
		if x == ip {
			return s
		}
	}
	return append(s, ip)
}

// cnameChain follows CNAME records from name through the answer section.
func cnameChain(name string, answer []dns.RR) []string {
	next := map[string]string{}
	for _, rr := range answer {
		if c, ok := rr.(*dns.CNAME); ok {
			next[strings.ToLower(c.Hdr.Name)] = strings.ToLower(c.Target)
		}
	}
	var chain []string
	cur := strings.ToLower(dns.Fqdn(name))
	for i := 0; i < 16; i++ { // loop guard
		t, ok := next[cur]
		if !ok {
			break
		}
		chain = append(chain, textsafe.Clean(strings.TrimSuffix(t, "."), 255))
		cur = t
	}
	return chain
}

// MX is a mail exchanger.
type MX struct {
	Pref uint16 `json:"pref"`
	Host string `json:"host"`
}

// SOA is the zone's start of authority.
type SOA struct {
	NS      string `json:"ns"`
	Mbox    string `json:"mbox"`
	Serial  uint32 `json:"serial"`
	Refresh uint32 `json:"refresh"`
	Retry   uint32 `json:"retry"`
	Expire  uint32 `json:"expire"`
	MinTTL  uint32 `json:"min_ttl"`
}

// CAA is a certification authority authorisation record.
type CAA struct {
	Flag  uint8  `json:"flag"`
	Tag   string `json:"tag"`
	Value string `json:"value"`
}

// DomainRecords are the apex records shown in the domain view.
type DomainRecords struct {
	A      []netip.Addr      `json:"a,omitempty"`
	AAAA   []netip.Addr      `json:"aaaa,omitempty"`
	NS     []string          `json:"ns,omitempty"`
	MX     []MX              `json:"mx,omitempty"`
	TXT    []string          `json:"txt,omitempty"`
	SOA    *SOA              `json:"soa,omitempty"`
	CAA    []CAA             `json:"caa,omitempty"`
	DMARC  []string          `json:"dmarc,omitempty"`
	MTASTS []string          `json:"mta_sts,omitempty"`
	TLSRPT []string          `json:"tls_rpt,omitempty"`
	Errors map[string]string `json:"errors,omitempty"`
}

// LookupDomain fetches the apex record set concurrently.
func (r *Resolver) LookupDomain(ctx context.Context, domain string) DomainRecords {
	type job struct {
		key   string
		name  string
		qtype uint16
	}
	jobs := []job{
		{"A", domain, dns.TypeA}, {"AAAA", domain, dns.TypeAAAA},
		{"NS", domain, dns.TypeNS}, {"MX", domain, dns.TypeMX},
		{"TXT", domain, dns.TypeTXT}, {"SOA", domain, dns.TypeSOA},
		{"CAA", domain, dns.TypeCAA},
		{"DMARC", "_dmarc." + domain, dns.TypeTXT},
		{"MTA-STS", "_mta-sts." + domain, dns.TypeTXT},
		{"TLS-RPT", "_smtp._tls." + domain, dns.TypeTXT},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out DomainRecords
	for _, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, err := r.Exchange(ctx, j.name, j.qtype)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if out.Errors == nil {
					out.Errors = map[string]string{}
				}
				out.Errors[j.key] = textsafe.Clean(err.Error(), 200)
				return
			}
			fill(&out, j.key, m.Answer)
		}()
	}
	wg.Wait()
	return out
}

func fill(out *DomainRecords, key string, answer []dns.RR) {
	host := func(s string) string { return textsafe.Clean(strings.ToLower(strings.TrimSuffix(s, ".")), 255) }
	for _, rr := range answer {
		switch v := rr.(type) {
		case *dns.A:
			if key == "A" {
				if ip, ok := netip.AddrFromSlice(v.A.To4()); ok {
					out.A = appendUnique(out.A, ip)
				}
			}
		case *dns.AAAA:
			if key == "AAAA" {
				if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
					out.AAAA = appendUnique(out.AAAA, ip)
				}
			}
		case *dns.NS:
			out.NS = append(out.NS, host(v.Ns))
		case *dns.MX:
			out.MX = append(out.MX, MX{Pref: v.Preference, Host: host(v.Mx)})
		case *dns.TXT:
			txt := textsafe.Clean(strings.Join(v.Txt, ""), 2048)
			switch key {
			case "TXT":
				out.TXT = append(out.TXT, txt)
			case "DMARC":
				out.DMARC = append(out.DMARC, txt)
			case "MTA-STS":
				out.MTASTS = append(out.MTASTS, txt)
			case "TLS-RPT":
				out.TLSRPT = append(out.TLSRPT, txt)
			}
		case *dns.SOA:
			out.SOA = &SOA{NS: host(v.Ns), Mbox: host(v.Mbox), Serial: v.Serial,
				Refresh: v.Refresh, Retry: v.Retry, Expire: v.Expire, MinTTL: v.Minttl}
		case *dns.CAA:
			out.CAA = append(out.CAA, CAA{Flag: v.Flag, Tag: textsafe.Clean(v.Tag, 32), Value: textsafe.Clean(v.Value, 255)})
		}
	}
}
