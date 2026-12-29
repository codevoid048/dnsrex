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

// Default returns the built-in passive sources.
func Default(c *fetch.Client, certspotterKey string) []Source {
	c.SetHostRate("crt.sh", 12*time.Second, 1) // about 5 requests per minute
	c.SetHostRate("api.certspotter.com", time.Second, 2)
	c.SetHostRate("ctl.shodan.io", time.Second, 2)
	return []Source{
		&CrtSh{Client: c},
		&CertSpotter{Client: c, APIKey: certspotterKey},
		&ShodanCT{Client: c},
	}
}
