package active

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/time/rate"

	"github.com/codevoid048/dnsrex/internal/netsafe"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// DNSSEC denial of existence modes.
const (
	DenialNone    = "unsigned"
	DenialNSEC    = "nsec"
	DenialNSEC3   = "nsec3"
	DenialCompact = "compact" // minimal NSEC from an online signer: not walkable
	DenialUnknown = "unknown"
)

// AXFR outcomes per nameserver address.
const (
	AXFRAllowed = "allowed"
	AXFRRefused = "refused"
	AXFRBlocked = "blocked"
	AXFRError   = "error"
)

// ZoneInfo describes the scan root's zone as seen by its own nameservers.
type ZoneInfo struct {
	Zone        string        `json:"zone"`
	Nameservers []NSResult    `json:"nameservers"`
	Denial      string        `json:"dnssec_denial"`
	NSEC3       *NSEC3Params  `json:"nsec3,omitempty"`
	Walkable    bool          `json:"walkable"`
	Walked      int           `json:"walked_names,omitempty"`
	WalkNote    string        `json:"walk_note,omitempty"`
	Err         string        `json:"error,omitempty"`
	Duration    time.Duration `json:"duration_ns"`
}

// NSResult is the zone transfer attempt against one nameserver address.
type NSResult struct {
	Name    string `json:"name"`
	Addr    string `json:"addr"`
	AXFR    string `json:"axfr"`
	Records int    `json:"records,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// NSEC3Params are the zone's hashing parameters. Hash cracking is not
// implemented; see TODO.md.
type NSEC3Params struct {
	Hash       uint8  `json:"hash"`
	Iterations uint16 `json:"iterations"`
	SaltLen    int    `json:"salt_len"`
	OptOut     bool   `json:"opt_out"`
}

// ZoneOptions configures zone checks.
type ZoneOptions struct {
	Resolver *resolve.Resolver     // finds the zone apex and nameservers
	Allow    func(netip.Addr) bool // nameserver address policy; default netsafe
	Servers  []string              // host:port override of the nameservers (tests)
	Timeout  time.Duration         // per query, default 5s
	MaxNames int                   // per technique, default 100k
	QPS      int                   // direct queries to nameservers, default 20
}

// Zone runs zone transfer and NSEC walking for the zone containing root.
// found receives every in-zone owner name with the technique ("axfr" or
// "nsec"); names are untrusted and are normalised by the caller.
func Zone(ctx context.Context, root string, opt ZoneOptions, found func(name, technique string)) ZoneInfo {
	start := time.Now()
	if opt.Allow == nil {
		opt.Allow = func(ip netip.Addr) bool { return !netsafe.IsBlocked(ip) }
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	if opt.MaxNames <= 0 {
		opt.MaxNames = 100_000
	}
	if opt.QPS <= 0 {
		opt.QPS = 20
	}
	z := &zoner{opt: opt, lim: rate.NewLimiter(rate.Limit(opt.QPS), opt.QPS)}
	info := ZoneInfo{Zone: root, Denial: DenialUnknown}
	defer func() { info.Duration = time.Since(start) }()

	apex, servers, err := z.nameservers(ctx, root)
	if err != nil {
		info.Err = textsafe.Clean(err.Error(), 200)
		return info
	}
	info.Zone = apex

	var usable []NSResult
	for _, ns := range servers {
		if ns.AXFR == AXFRBlocked {
			info.Nameservers = append(info.Nameservers, ns)
			continue
		}
		usable = append(usable, ns)
	}
	for _, ns := range usable {
		res := z.transfer(ctx, apex, ns, found)
		info.Nameservers = append(info.Nameservers, res)
	}
	if len(usable) == 0 {
		info.Err = "no reachable nameserver addresses"
		return info
	}

	srv := usable[0].Addr
	info.Denial, info.NSEC3 = z.denial(ctx, apex, srv)
	if info.Denial == DenialNSEC {
		info.Walkable = true
		info.Walked, info.WalkNote = z.walk(ctx, apex, srv, found)
	}
	return info
}

type zoner struct {
	opt ZoneOptions
	lim *rate.Limiter
}

// nameservers finds the zone apex (root may be below it) and the
// addresses of its nameservers, applying the address policy.
func (z *zoner) nameservers(ctx context.Context, root string) (string, []NSResult, error) {
	if len(z.opt.Servers) > 0 {
		var out []NSResult
		for _, s := range z.opt.Servers {
			out = append(out, NSResult{Name: s, Addr: s})
		}
		return root, out, nil
	}
	r := z.opt.Resolver
	apex := root
	resp, err := r.Exchange(ctx, root, dns.TypeSOA)
	if err != nil {
		return "", nil, fmt.Errorf("SOA lookup: %w", err)
	}
	if !hasType(resp.Answer, dns.TypeSOA) {
		for _, rr := range resp.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				apex = strings.ToLower(strings.TrimSuffix(soa.Hdr.Name, "."))
			}
		}
	}
	resp, err = r.Exchange(ctx, apex, dns.TypeNS)
	if err != nil {
		return "", nil, fmt.Errorf("NS lookup: %w", err)
	}
	var names []string
	for _, rr := range resp.Answer {
		if ns, ok := rr.(*dns.NS); ok {
			names = append(names, strings.ToLower(strings.TrimSuffix(ns.Ns, ".")))
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) == 0 {
		return "", nil, fmt.Errorf("no NS records for %s", apex)
	}
	var out []NSResult
	for _, n := range names[:min(len(names), 8)] {
		h := r.LookupHost(ctx, n)
		ips := append(slices.Clone(h.IPv4), h.IPv6...)
		for _, ip := range ips[:min(len(ips), 2)] {
			res := NSResult{Name: textsafe.Clean(n, 253), Addr: net.JoinHostPort(ip.String(), "53")}
			if !z.opt.Allow(ip) {
				res.AXFR, res.Detail = AXFRBlocked, "private or reserved address, not contacted"
			}
			out = append(out, res)
		}
	}
	return apex, out, nil
}

// transfer attempts AXFR. The TCP connection is dialled here so the
// address policy and an overall deadline apply; record and name counts are
// capped, after which the connection is closed and the stream drained.
func (z *zoner) transfer(ctx context.Context, apex string, ns NSResult, found func(string, string)) NSResult {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	d := netsafe.Dialer(z.allowAddr, z.opt.Timeout)
	conn, err := d.DialContext(ctx, "tcp", ns.Addr)
	if err != nil {
		ns.AXFR, ns.Detail = AXFRError, textsafe.Clean(err.Error(), 200)
		if errors.Is(err, netsafe.ErrBlocked) {
			ns.AXFR = AXFRBlocked
		}
		return ns
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()

	t := &dns.Transfer{Conn: &dns.Conn{Conn: conn}, ReadTimeout: z.opt.Timeout, WriteTimeout: z.opt.Timeout}
	q := new(dns.Msg)
	q.SetAxfr(dns.Fqdn(apex))
	env, err := t.In(q, ns.Addr)
	if err != nil {
		ns.AXFR, ns.Detail = AXFRError, textsafe.Clean(err.Error(), 200)
		return ns
	}
	names := map[string]bool{}
	capped := false
	for e := range env {
		if e.Error != nil {
			if ns.Records == 0 {
				ns.AXFR, ns.Detail = AXFRRefused, textsafe.Clean(e.Error.Error(), 200)
				if strings.Contains(strings.ToLower(e.Error.Error()), "refused") || strings.Contains(e.Error.Error(), "bad xfr rcode") {
					ns.Detail = "transfer refused"
				}
			}
			continue // the channel closes after an error
		}
		if capped {
			continue // draining after close
		}
		for _, rr := range e.RR {
			ns.Records++
			name := strings.ToLower(strings.TrimSuffix(rr.Header().Name, "."))
			if !names[name] {
				names[name] = true
				found(name, "axfr")
			}
			if ns.Records >= 1_000_000 || len(names) >= z.opt.MaxNames {
				capped = true
				ns.Detail = "stopped at the record cap"
				conn.Close()
				break
			}
		}
	}
	if ns.Records > 0 {
		ns.AXFR = AXFRAllowed
	} else if ns.AXFR == "" {
		ns.AXFR, ns.Detail = AXFRRefused, "empty transfer"
	}
	return ns
}

func (z *zoner) allowAddr(ip netip.Addr) bool { return z.opt.Allow(ip) }

// query sends one question straight to a nameserver with DNSSEC OK set.
func (z *zoner) query(ctx context.Context, srv, name string, qtype uint16) (*dns.Msg, error) {
	if err := z.lim.Wait(ctx); err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(srv)
	if ip, err := netip.ParseAddr(host); err != nil || !z.opt.Allow(ip) {
		return nil, netsafe.ErrBlocked
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = false
	q.SetEdns0(1232, true)
	c := &dns.Client{Net: "udp", Timeout: z.opt.Timeout}
	resp, _, err := c.ExchangeContext(ctx, q, srv)
	if err == nil && resp.Truncated {
		c.Net = "tcp"
		resp, _, err = c.ExchangeContext(ctx, q, srv)
	}
	return resp, err
}

// denial asks for a name that cannot exist and reads the proof of
// non-existence. Online signers (Cloudflare, Route 53, NS1 and others)
// return a minimal NSEC whose next name is "\000.<qname>", which reveals
// nothing; those zones are reported as compact and not walked.
func (z *zoner) denial(ctx context.Context, apex, srv string) (string, *NSEC3Params) {
	qname := fmt.Sprintf("zz%016x.%s", rand.Uint64(), apex)
	resp, err := z.query(ctx, srv, qname, dns.TypeA)
	if err != nil {
		return DenialUnknown, nil
	}
	sawSig := false
	for _, rr := range resp.Ns {
		switch v := rr.(type) {
		case *dns.NSEC3:
			return DenialNSEC3, &NSEC3Params{Hash: v.Hash, Iterations: v.Iterations, SaltLen: len(v.Salt) / 2, OptOut: v.Flags&1 == 1}
		case *dns.NSEC:
			owner := strings.ToLower(strings.TrimSuffix(v.Hdr.Name, "."))
			next := strings.ToLower(v.NextDomain)
			if owner == strings.ToLower(qname) || strings.HasPrefix(next, `\000.`) {
				return DenialCompact, nil
			}
			return DenialNSEC, nil
		case *dns.RRSIG:
			sawSig = true
		}
	}
	if sawSig {
		return DenialUnknown, nil
	}
	return DenialNone, nil
}

// walk follows the NSEC chain from the apex: each NSEC record names the
// next owner in canonical order, until the chain wraps back to the apex.
func (z *zoner) walk(ctx context.Context, apex, srv string, found func(string, string)) (int, string) {
	seen := map[string]bool{apex: true}
	cur, n := apex, 0
	for {
		if ctx.Err() != nil {
			return n, "stopped: scan ended"
		}
		resp, err := z.query(ctx, srv, cur, dns.TypeNSEC)
		if err != nil {
			return n, "stopped: " + textsafe.Clean(err.Error(), 120)
		}
		var next string
		for _, rr := range append(resp.Answer, resp.Ns...) {
			if v, ok := rr.(*dns.NSEC); ok && strings.EqualFold(strings.TrimSuffix(v.Hdr.Name, "."), cur) {
				next = strings.ToLower(strings.TrimSuffix(v.NextDomain, "."))
			}
		}
		switch {
		case next == "":
			return n, "stopped: no NSEC record for " + textsafe.Clean(cur, 120)
		case next == apex:
			return n, "complete"
		case !dns.IsSubDomain(apex+".", next+"."):
			return n, "stopped: chain left the zone"
		case strings.HasPrefix(next, `\000`):
			return n, "stopped: minimal NSEC (online signer)"
		case seen[next]:
			return n, "stopped: loop in chain"
		}
		seen[next] = true
		found(next, "nsec")
		if n++; n >= z.opt.MaxNames {
			return n, "stopped at the name cap"
		}
		cur = next
	}
}

func hasType(rrs []dns.RR, t uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}
