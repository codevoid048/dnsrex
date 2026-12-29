// Package dnstest runs a tiny in-process authoritative DNS server for
// tests. It supports A, AAAA, CNAME chains and wildcards over UDP and TCP,
// and optionally zone transfers and DNSSEC denial (NSEC, compact NSEC or
// NSEC3, without signatures).
package dnstest

import (
	"net"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// Zone maps lowercase names (no trailing dot) to records. Wildcards are
// written as "*.parent".
type Zone struct {
	A     map[string][]string
	AAAA  map[string][]string
	CNAME map[string]string
	TXT   map[string][]string
	MX    map[string][]string
	NS    map[string][]string

	Apex     string // zone apex for AXFR and NSEC
	AXFR     bool   // allow zone transfers
	Denial   string // "", "nsec", "compact", "compact-nxname" (Cloudflare style) or "nsec3"
	LieNXDom string // if set, answer every NXDOMAIN with this A record
	// DropMissing leaves queries for names that do not exist unanswered,
	// like resolvers that time out instead of returning NXDOMAIN.
	DropMissing bool
	ENT         bool // answer NOERROR (no data) for names that only have children (RFC 8020)
	// Flaky names answer SERVFAIL to their first n queries.
	Flaky map[string]int
}

// Server is a running test DNS server.
type Server struct {
	Addr    string
	zone    Zone
	mu      sync.Mutex
	queries int
}

// Start launches UDP and TCP servers on one 127.0.0.1 port and stops them
// at test cleanup.
func Start(t *testing.T, z Zone) *Server {
	t.Helper()
	pc, ln, err := listenPair()
	if err != nil {
		t.Fatalf("no free port for UDP and TCP: %v", err)
	}
	s := &Server{Addr: pc.LocalAddr().String(), zone: z}
	udp := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(s.handle)}
	tcp := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(s.handle)}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	t.Cleanup(func() { _ = udp.Shutdown(); _ = tcp.Shutdown() })
	return s
}

// listenPair opens UDP and TCP on the same loopback port. TCP picks the
// port first: Windows reserves large TCP port ranges (Hyper-V), so a port
// that is free for UDP is often refused for TCP. The other order is tried
// too, in case UDP is the restricted one.
func listenPair() (net.PacketConn, net.Listener, error) {
	var last error
	for i := 0; i < 40; i++ {
		if i%2 == 0 {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			pc, err := net.ListenPacket("udp", ln.Addr().String())
			if err == nil {
				return pc, ln, nil
			}
			ln.Close()
			last = err
		} else {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			ln, err := net.Listen("tcp", pc.LocalAddr().String())
			if err == nil {
				return pc, ln, nil
			}
			pc.Close()
			last = err
		}
	}
	return nil, nil, last
}

// Queries returns how many questions were answered.
func (s *Server) Queries() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queries
}

func (s *Server) handle(w dns.ResponseWriter, req *dns.Msg) {
	s.mu.Lock()
	s.queries++
	s.mu.Unlock()
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	q := req.Question[0]
	name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	s.mu.Lock()
	flaky := s.zone.Flaky[name] > 0
	if flaky {
		s.zone.Flaky[name]--
	}
	s.mu.Unlock()
	if flaky {
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}
	if q.Qtype == dns.TypeAXFR {
		s.axfr(w, req)
		return
	}
	if q.Qtype == dns.TypeNSEC && s.zone.Denial == "nsec" {
		if next, ok := s.nextOwner(name); ok && s.has(name) {
			m.Answer = append(m.Answer, nsec(name, next))
			_ = w.WriteMsg(m)
			return
		}
	}

	for i := 0; i < 8; i++ {
		owner, exists := s.lookup(name)
		if !exists && s.zone.ENT && s.hasChildren(name) {
			break // empty non-terminal: NOERROR, no answer
		}
		if !exists {
			if s.zone.DropMissing {
				return
			}
			if s.zone.LieNXDom != "" {
				m.Answer = append(m.Answer, &dns.A{Hdr: hdr(name, dns.TypeA), A: net.ParseIP(s.zone.LieNXDom).To4()})
				break
			}
			m.Rcode = dns.RcodeNameError
			s.denial(m, name)
			break
		}
		if target, ok := s.zone.CNAME[owner]; ok && q.Qtype != dns.TypeCNAME {
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: hdr(name, dns.TypeCNAME), Target: dns.Fqdn(target)})
			name = target
			continue
		}
		m.Answer = append(m.Answer, s.records(owner, name, q.Qtype)...)
		break
	}
	_ = w.WriteMsg(m)
}

// lookup returns the zone owner that answers for name: the exact name, or
// the closest wildcard.
func (s *Server) lookup(name string) (string, bool) {
	if s.has(name) {
		return name, true
	}
	rest := name
	for {
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			return "", false
		}
		rest = rest[i+1:]
		if s.has("*." + rest) {
			return "*." + rest, true
		}
		if s.has(rest) {
			return "", false // closer encloser exists, no wildcard below it
		}
	}
}

func (s *Server) hasChildren(n string) bool {
	suffix := "." + n
	for _, o := range s.owners() {
		if strings.HasSuffix(o, suffix) {
			return true
		}
	}
	return false
}

func (s *Server) has(n string) bool {
	_, a := s.zone.A[n]
	_, aaaa := s.zone.AAAA[n]
	_, c := s.zone.CNAME[n]
	_, t := s.zone.TXT[n]
	_, mx := s.zone.MX[n]
	_, ns := s.zone.NS[n]
	return a || aaaa || c || t || mx || ns
}

func (s *Server) records(owner, name string, qtype uint16) []dns.RR {
	var out []dns.RR
	switch qtype {
	case dns.TypeA:
		for _, ip := range s.zone.A[owner] {
			out = append(out, &dns.A{Hdr: hdr(name, dns.TypeA), A: net.ParseIP(ip).To4()})
		}
	case dns.TypeAAAA:
		for _, ip := range s.zone.AAAA[owner] {
			out = append(out, &dns.AAAA{Hdr: hdr(name, dns.TypeAAAA), AAAA: net.ParseIP(ip)})
		}
	case dns.TypeTXT:
		for _, t := range s.zone.TXT[owner] {
			out = append(out, &dns.TXT{Hdr: hdr(name, dns.TypeTXT), Txt: []string{t}})
		}
	case dns.TypeMX:
		for _, h := range s.zone.MX[owner] {
			out = append(out, &dns.MX{Hdr: hdr(name, dns.TypeMX), Preference: 10, Mx: dns.Fqdn(h)})
		}
	case dns.TypeNS:
		for _, h := range s.zone.NS[owner] {
			out = append(out, &dns.NS{Hdr: hdr(name, dns.TypeNS), Ns: dns.Fqdn(h)})
		}
	}
	return out
}

func hdr(name string, t uint16) dns.RR_Header {
	return dns.RR_Header{Name: dns.Fqdn(name), Rrtype: t, Class: dns.ClassINET, Ttl: 60}
}

// owners returns every owner name in canonical DNS order (labels compared
// right to left).
func (s *Server) owners() []string {
	set := map[string]bool{}
	for _, m := range []map[string][]string{s.zone.A, s.zone.AAAA, s.zone.TXT, s.zone.MX, s.zone.NS} {
		for k := range m {
			set[k] = true
		}
	}
	for k := range s.zone.CNAME {
		set[k] = true
	}
	if s.zone.Apex != "" {
		set[s.zone.Apex] = true
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	key := func(n string) string {
		l := strings.Split(n, ".")
		for i, j := 0, len(l)-1; i < j; i, j = i+1, j-1 {
			l[i], l[j] = l[j], l[i]
		}
		return strings.Join(l, "\x00")
	}
	sort.Slice(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out
}

// nextOwner is the owner after name in canonical order, wrapping to the
// apex.
func (s *Server) nextOwner(name string) (string, bool) {
	o := s.owners()
	for i, n := range o {
		if n == name {
			return o[(i+1)%len(o)], true
		}
	}
	return "", false
}

func (s *Server) denial(m *dns.Msg, qname string) {
	switch s.zone.Denial {
	case "compact":
		m.Rcode = dns.RcodeSuccess // black lies: NODATA instead of NXDOMAIN
		m.Ns = append(m.Ns, nsec(qname, "\\000."+qname))
	case "compact-nxname":
		m.Rcode = dns.RcodeSuccess
		m.Ns = append(m.Ns, &dns.NSEC{Hdr: hdr(qname, dns.TypeNSEC), NextDomain: dns.Fqdn("\\000." + qname), TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME}})
	case "nsec":
		o := s.owners()
		prev := o[len(o)-1]
		for _, n := range o {
			if n == qname {
				break
			}
			prev = n
		}
		next, _ := s.nextOwner(prev)
		m.Ns = append(m.Ns, nsec(prev, next))
	case "nsec3":
		m.Ns = append(m.Ns, &dns.NSEC3{Hdr: hdr("abc."+s.zone.Apex, dns.TypeNSEC3), Hash: dns.SHA1, Iterations: 0, SaltLength: 0, NextDomain: "def", Flags: 1})
	}
}

func nsec(owner, next string) *dns.NSEC {
	return &dns.NSEC{Hdr: hdr(owner, dns.TypeNSEC), NextDomain: dns.Fqdn(next), TypeBitMap: []uint16{dns.TypeA, dns.TypeNSEC}}
}

func (s *Server) axfr(w dns.ResponseWriter, req *dns.Msg) {
	if !s.zone.AXFR {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		_ = w.WriteMsg(m)
		return
	}
	soa := &dns.SOA{Hdr: hdr(s.zone.Apex, dns.TypeSOA), Ns: dns.Fqdn("ns1." + s.zone.Apex), Mbox: dns.Fqdn("hostmaster." + s.zone.Apex), Serial: 1}
	rrs := []dns.RR{soa}
	for _, o := range s.owners() {
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeMX, dns.TypeNS} {
			rrs = append(rrs, s.records(o, o, t)...)
		}
		if c, ok := s.zone.CNAME[o]; ok {
			rrs = append(rrs, &dns.CNAME{Hdr: hdr(o, dns.TypeCNAME), Target: dns.Fqdn(c)})
		}
	}
	rrs = append(rrs, soa)
	ch := make(chan *dns.Envelope)
	tr := new(dns.Transfer)
	go func() {
		for i := 0; i < len(rrs); i += 50 {
			ch <- &dns.Envelope{RR: rrs[i:min(i+50, len(rrs))]}
		}
		close(ch)
	}()
	_ = tr.Out(w, req, ch)
	w.Hijack()
}
