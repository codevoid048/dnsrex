// Package rdap looks up domain registration data over RDAP, discovering the
// right server from the IANA bootstrap registry.
package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/codevoid048/dnsrex/internal/fetch"
	"github.com/codevoid048/dnsrex/internal/textsafe"
)

const bootstrapURL = "https://data.iana.org/rdap/dns.json"

// ErrNoServer means the TLD publishes no RDAP service (common for ccTLDs).
var ErrNoServer = errors.New("no RDAP server published for this TLD")

// Info is the subset of RDAP data the report needs. Strings are sanitised.
type Info struct {
	Domain        string    `json:"domain"`
	Registrar     string    `json:"registrar,omitempty"`
	RegistrarIANA string    `json:"registrar_iana_id,omitempty"`
	AbuseEmail    string    `json:"abuse_email,omitempty"`
	Created       time.Time `json:"created,omitzero"`
	Expires       time.Time `json:"expires,omitzero"`
	Updated       time.Time `json:"updated,omitzero"`
	Status        []string  `json:"status,omitempty"`
	Nameservers   []string  `json:"nameservers,omitempty"`
	DNSSEC        bool      `json:"dnssec"`
	Server        string    `json:"server"`
}

// Client performs lookups.
type Client struct {
	Fetch *fetch.Client
}

// Lookup returns registration data for a registrable domain.
func (c *Client) Lookup(ctx context.Context, domain string) (*Info, error) {
	b, err := c.Fetch.Get(ctx, fetch.Request{URL: bootstrapURL, MaxBytes: 2 << 20})
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	base, err := ServerFor(b, domain)
	if err != nil {
		return nil, err
	}
	u := strings.TrimSuffix(base, "/") + "/domain/" + url.PathEscape(domain)
	body, err := c.Fetch.Get(ctx, fetch.Request{
		URL:      u,
		Headers:  map[string]string{"Accept": "application/rdap+json, application/json"},
		MaxBytes: 4 << 20,
	})
	if err != nil {
		return nil, err
	}
	info, err := Parse(body)
	if err != nil {
		return nil, err
	}
	info.Server = base
	if info.Domain == "" {
		info.Domain = domain
	}
	return info, nil
}

type bootstrap struct {
	Services [][][]string `json:"services"`
}

// ServerFor picks the RDAP base URL for domain's TLD from the bootstrap
// file, preferring https.
func ServerFor(bootstrapJSON []byte, domain string) (string, error) {
	var bs bootstrap
	if err := json.Unmarshal(bootstrapJSON, &bs); err != nil {
		return "", fmt.Errorf("bootstrap: decode: %w", err)
	}
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	for _, svc := range bs.Services {
		if len(svc) < 2 {
			continue
		}
		for _, t := range svc[0] {
			if strings.EqualFold(t, tld) {
				return pickURL(svc[1])
			}
		}
	}
	return "", ErrNoServer
}

func pickURL(urls []string) (string, error) {
	for _, u := range urls {
		if strings.HasPrefix(u, "https://") {
			return u, nil
		}
	}
	if len(urls) > 0 {
		return urls[0], nil
	}
	return "", ErrNoServer
}

type rdapDomain struct {
	LDHName     string       `json:"ldhName"`
	Status      []string     `json:"status"`
	Events      []rdapEvent  `json:"events"`
	Entities    []rdapEntity `json:"entities"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	SecureDNS *struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapEntity struct {
	Roles     []string          `json:"roles"`
	VCard     []json.RawMessage `json:"vcardArray"`
	PublicIDs []struct {
		Type       string `json:"type"`
		Identifier string `json:"identifier"`
	} `json:"publicIds"`
	Entities []rdapEntity `json:"entities"`
}

// Parse decodes an RDAP domain object.
func Parse(b []byte) (*Info, error) {
	var d rdapDomain
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("rdap: decode: %w", err)
	}
	info := &Info{Domain: strings.ToLower(clean(d.LDHName))}
	for _, s := range d.Status {
		info.Status = append(info.Status, clean(s))
	}
	for _, e := range d.Events {
		t, err := time.Parse(time.RFC3339, e.Date)
		if err != nil {
			continue
		}
		switch e.Action {
		case "registration":
			info.Created = t.UTC()
		case "expiration":
			info.Expires = t.UTC()
		case "last changed":
			info.Updated = t.UTC()
		}
	}
	for _, ns := range d.Nameservers {
		info.Nameservers = append(info.Nameservers, strings.ToLower(clean(ns.LDHName)))
	}
	if d.SecureDNS != nil {
		info.DNSSEC = d.SecureDNS.DelegationSigned
	}
	for _, e := range d.Entities {
		if !hasRole(e, "registrar") {
			continue
		}
		info.Registrar = clean(vcardField(e.VCard, "fn"))
		for _, id := range e.PublicIDs {
			if id.Type == "IANA Registrar ID" {
				info.RegistrarIANA = clean(id.Identifier)
			}
		}
		for _, sub := range e.Entities {
			if hasRole(sub, "abuse") {
				info.AbuseEmail = clean(vcardField(sub.VCard, "email"))
			}
		}
	}
	return info, nil
}

func hasRole(e rdapEntity, role string) bool {
	for _, r := range e.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// vcardField extracts a text property from a jCard: ["vcard", [[name,
// params, type, value], ...]].
func vcardField(vc []json.RawMessage, name string) string {
	if len(vc) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if json.Unmarshal(vc[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var n, v string
		if json.Unmarshal(p[0], &n) != nil || n != name {
			continue
		}
		if json.Unmarshal(p[3], &v) == nil {
			return v
		}
	}
	return ""
}

func clean(s string) string { return textsafe.Clean(s, 256) }
