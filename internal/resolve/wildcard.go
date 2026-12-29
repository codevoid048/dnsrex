package resolve

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sync"

	"golang.org/x/sync/singleflight"

	"github.com/codevoid048/dnsrex/internal/target"
)

// Wildcard detects DNS wildcards at any level between a host and the scan
// root. Each parent zone is probed once with random labels; the answers are
// cached and compared with each host's answers.
type Wildcard struct {
	r      *Resolver
	root   string
	probes int
	label  func() string

	g     singleflight.Group
	mu    sync.Mutex
	cache map[string]*wildSet
}

type wildSet struct {
	active bool
	ips    map[netip.Addr]bool
	cnames map[string]bool
}

// NewWildcard returns a detector rooted at root.
func NewWildcard(r *Resolver, root string) *Wildcard {
	return &Wildcard{
		r:      r,
		root:   root,
		probes: 3,
		label: func() string {
			return fmt.Sprintf("zz%016x", rand.Uint64())
		},
		cache: map[string]*wildSet{},
	}
}

// Match reports whether host's answers are explained by a wildcard. It
// returns the wildcard owner, for example "*.dev.example.com".
func (w *Wildcard) Match(ctx context.Context, name string, h Host) (string, bool) {
	if h.Status != StatusResolved {
		return "", false // a wildcard would have made it resolve
	}
	// Walk from the root down so the highest wildcard that explains the
	// answer wins: probes under b.wild.example.com also resolve through
	// *.wild.example.com, which would otherwise be misreported as a
	// separate *.b.wild.example.com wildcard.
	parents := target.Parents(name, w.root)
	for i := len(parents) - 1; i >= 0; i-- {
		parent := parents[i]
		set := w.probe(ctx, parent)
		if set.active && set.explains(h) {
			return "*." + parent, true
		}
	}
	return "", false
}

// Active returns the parents found to have wildcards so far.
func (w *Wildcard) Active() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for p, s := range w.cache {
		if s.active {
			out = append(out, "*."+p)
		}
	}
	return out
}

func (w *Wildcard) probe(ctx context.Context, parent string) *wildSet {
	w.mu.Lock()
	if s, ok := w.cache[parent]; ok {
		w.mu.Unlock()
		return s
	}
	w.mu.Unlock()

	v, _, _ := w.g.Do(parent, func() (any, error) {
		set := &wildSet{ips: map[netip.Addr]bool{}, cnames: map[string]bool{}}
		for i := 0; i < w.probes; i++ {
			h := w.r.LookupHost(ctx, w.label()+"."+parent)
			if h.Status != StatusResolved {
				continue
			}
			set.active = true
			for _, ip := range append(h.IPv4, h.IPv6...) {
				set.ips[ip] = true
			}
			for _, c := range h.CNAMEs {
				set.cnames[c] = true
			}
		}
		if ctx.Err() == nil { // do not cache a probe cut short by cancellation
			w.mu.Lock()
			w.cache[parent] = set
			w.mu.Unlock()
		}
		return set, nil
	})
	return v.(*wildSet)
}

// explains is true when every address of h came from the wildcard, or h's
// first CNAME target is one the wildcard also points at.
func (s *wildSet) explains(h Host) bool {
	if len(h.CNAMEs) > 0 && s.cnames[h.CNAMEs[0]] {
		return true
	}
	ips := append(append([]netip.Addr(nil), h.IPv4...), h.IPv6...)
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !s.ips[ip] {
			return false
		}
	}
	return true
}

// IsWildcard reports whether parent answers for random labels. Results are
// cached, so brute force can ask once per parent cheaply.
func (w *Wildcard) IsWildcard(ctx context.Context, parent string) bool {
	return w.probe(ctx, parent).active
}
