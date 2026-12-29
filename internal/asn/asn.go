// Package asn maps IP addresses to their origin network (ASN, organisation,
// prefix, country). The default backend is Team Cymru's DNS interface; the
// Lookup interface lets an offline database replace it later.
package asn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// Info describes the network an address belongs to.
type Info struct {
	IP       string `json:"ip"`
	ASN      uint32 `json:"asn,omitempty"`
	Org      string `json:"org,omitempty"`      // registry name, e.g. CLOUDFLARENET - Cloudflare, Inc., US
	Name     string `json:"name,omitempty"`     // friendly provider name when known
	Prefix   string `json:"prefix,omitempty"`   // announced BGP prefix
	Country  string `json:"country,omitempty"`  // registry country code
	Registry string `json:"registry,omitempty"` // arin, ripencc, ...
}

// Label is the best short description for display.
func (i *Info) Label() string {
	switch {
	case i == nil:
		return ""
	case i.Name != "":
		return i.Name
	case i.Org != "":
		org, _, _ := strings.Cut(i.Org, " - ")
		return org
	case i.ASN != 0:
		return "AS" + strconv.FormatUint(uint64(i.ASN), 10)
	}
	return ""
}

// Lookup resolves an address to its network.
type Lookup interface {
	Lookup(ctx context.Context, ip netip.Addr) (*Info, error)
}

// ErrNotFound means the address is not announced in BGP.
var ErrNotFound = errors.New("asn: address not announced")

// Cymru queries origin.asn.cymru.com / origin6.asn.cymru.com TXT records
// through the scan's resolver. Results are cached per IP and per ASN.
type Cymru struct {
	R *resolve.Resolver

	mu    sync.Mutex
	ips   map[netip.Addr]*Info
	orgs  map[uint32]string
	group singleflight.Group
}

// NewCymru returns a caching Cymru lookup.
func NewCymru(r *resolve.Resolver) *Cymru {
	return &Cymru{R: r, ips: map[netip.Addr]*Info{}, orgs: map[uint32]string{}}
}

// Lookup implements Lookup.
func (c *Cymru) Lookup(ctx context.Context, ip netip.Addr) (*Info, error) {
	ip = ip.Unmap()
	c.mu.Lock()
	if in, ok := c.ips[ip]; ok {
		c.mu.Unlock()
		return in, nil
	}
	c.mu.Unlock()

	v, err, _ := c.group.Do("ip:"+ip.String(), func() (any, error) {
		txt, err := c.txt(ctx, OriginQuery(ip))
		if err != nil {
			return nil, err
		}
		in, err := ParseOrigin(txt)
		if err != nil {
			return nil, err
		}
		in.IP = ip.String()
		in.Org = c.org(ctx, in.ASN)
		in.Name = FriendlyName(in.ASN)
		c.mu.Lock()
		c.ips[ip] = in
		c.mu.Unlock()
		return in, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*Info), nil
}

func (c *Cymru) org(ctx context.Context, asn uint32) string {
	c.mu.Lock()
	if o, ok := c.orgs[asn]; ok {
		c.mu.Unlock()
		return o
	}
	c.mu.Unlock()
	v, _, _ := c.group.Do("as:"+strconv.FormatUint(uint64(asn), 10), func() (any, error) {
		txt, err := c.txt(ctx, "AS"+strconv.FormatUint(uint64(asn), 10)+".asn.cymru.com")
		org := ""
		if err == nil {
			org = ParseASName(txt)
		}
		if err == nil || errors.Is(err, ErrNotFound) {
			c.mu.Lock()
			c.orgs[asn] = org
			c.mu.Unlock()
		}
		return org, nil
	})
	return v.(string)
}

func (c *Cymru) txt(ctx context.Context, name string) (string, error) {
	m, err := c.R.Exchange(ctx, name, dns.TypeTXT)
	if err != nil {
		return "", err
	}
	if m.Rcode == dns.RcodeNameError {
		return "", ErrNotFound
	}
	if m.Rcode != dns.RcodeSuccess {
		return "", fmt.Errorf("asn: %s", dns.RcodeToString[m.Rcode])
	}
	for _, rr := range m.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			return strings.Join(t.Txt, ""), nil
		}
	}
	return "", ErrNotFound
}

// OriginQuery builds the Cymru query name: reversed octets for IPv4,
// reversed nibbles for IPv6.
func OriginQuery(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	var sb strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		fmt.Fprintf(&sb, "%x.%x.", b[i]&0x0f, b[i]>>4)
	}
	sb.WriteString("origin6.asn.cymru.com")
	return sb.String()
}

// ParseOrigin parses "13335 | 172.64.151.0/24 | US | arin | 2015-02-25".
// When several ASNs originate the prefix ("13335 209242 | ..."), the first
// is kept.
func ParseOrigin(txt string) (*Info, error) {
	f := fields(txt)
	if len(f) < 4 {
		return nil, fmt.Errorf("asn: malformed origin record %q", textsafe.Clean(txt, 80))
	}
	first, _, _ := strings.Cut(f[0], " ")
	n, err := strconv.ParseUint(first, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("asn: bad ASN %q", textsafe.Clean(f[0], 20))
	}
	in := &Info{ASN: uint32(n), Prefix: clean(f[1]), Country: clean(f[2]), Registry: clean(f[3])}
	if _, err := netip.ParsePrefix(in.Prefix); err != nil {
		in.Prefix = ""
	}
	return in, nil
}

// ParseASName parses "13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US".
func ParseASName(txt string) string {
	f := fields(txt)
	if len(f) < 5 {
		return ""
	}
	return textsafe.Clean(strings.Join(f[4:], "|"), 120)
}

func fields(txt string) []string {
	parts := strings.Split(txt, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func clean(s string) string { return textsafe.Clean(s, 64) }

var friendly = map[uint32]string{
	13335: "Cloudflare", 209242: "Cloudflare",
	16509: "AWS", 14618: "AWS", 8987: "AWS",
	15169: "Google", 396982: "Google Cloud", 19527: "Google",
	8075: "Microsoft Azure", 8068: "Microsoft", 8069: "Microsoft",
	54113: "Fastly",
	20940: "Akamai", 16625: "Akamai", 63949: "Akamai Linode", 12222: "Akamai",
	14061: "DigitalOcean", 24940: "Hetzner", 16276: "OVHcloud",
	36459: "GitHub", 54825: "Packet/Equinix", 13414: "Twitter",
	32934: "Meta", 2635: "Automattic", 46606: "Unified Layer",
	20473: "Vultr", 60068: "CDN77", 22612: "Namecheap", 26496: "GoDaddy",
	31898: "Oracle Cloud", 45102: "Alibaba Cloud", 132203: "Tencent Cloud",
	19551: "Imperva Incapsula", 30148: "Sucuri", 15133: "Edgio",
	209: "Lumen", 3356: "Lumen", 7018: "AT&T", 3320: "Deutsche Telekom",
	40509: "Fly.io", 212317: "Hetzner Cloud",
}

// FriendlyName returns a short provider name for well known ASNs.
func FriendlyName(asn uint32) string { return friendly[asn] }
