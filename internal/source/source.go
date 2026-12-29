// Package source holds passive discovery plugins. Each source turns a
// domain into raw hostnames; normalisation and scope checks happen in the
// engine so every source is held to the same rules.
package source

import (
	"context"
	"time"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

// CertMeta is optional certificate context attached to a finding.
type CertMeta struct {
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
}

// Finding is one raw name reported by a source. Name is untrusted.
type Finding struct {
	Name   string
	Source string
	Cert   *CertMeta
}

// Source is a discovery plugin. Run must return when ctx is done, must call
// emit only from its own goroutine, and must treat all remote data as
// untrusted. An empty result is not proof that no subdomains exist.
type Source interface {
	Name() string
	Run(ctx context.Context, domain string, emit func(Finding)) error
}

// Keys holds optional API keys. Every source works without one.
type Keys struct {
	CertSpotter  string // CERTSPOTTER_API_KEY
	HackerTarget string // HACKERTARGET_API_KEY
}

// Default returns the built-in passive sources.
func Default(c *fetch.Client, keys Keys) []Source {
	c.SetHostRate("crt.sh", 12*time.Second, 1) // about 5 requests per minute
	c.SetHostRate("api.certspotter.com", time.Second, 2)
	c.SetHostRate("ctl.shodan.io", time.Second, 2)
	c.SetHostRate("web.archive.org", 5*time.Second, 1)
	c.SetHostRate("api.hackertarget.com", 2*time.Second, 1)
	c.SetHostRate("anubisdb.com", time.Second, 1)
	c.SetHostRate("api.subdomain.center", 2*time.Second, 1)
	c.SetHostRate("ip.thc.org", time.Second, 1)
	return []Source{
		&CrtSh{Client: c},
		&CertSpotter{Client: c, APIKey: keys.CertSpotter},
		&ShodanCT{Client: c},
		&Wayback{Client: c},
		&HackerTarget{Client: c, APIKey: keys.HackerTarget},
		&Anubis{Client: c},
		&SubdomainCenter{Client: c},
		&THC{Client: c},
	}
}
