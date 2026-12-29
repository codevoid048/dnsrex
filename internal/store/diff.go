package store

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/resolve"
)

// HostSnap is the comparable part of a host: enough to say what changed
// between scans, small enough to store per host per scan.
type HostSnap struct {
	Name     string    `json:"name"`
	Status   string    `json:"status"`
	Dangling bool      `json:"dangling,omitempty"`
	Wildcard bool      `json:"wildcard,omitempty"`
	IPs      []string  `json:"ips,omitempty"`
	CNAME    string    `json:"cname,omitempty"` // final CNAME target
	Hosting  string    `json:"hosting,omitempty"`
	HTTP     int       `json:"http,omitempty"` // primary response status
	Title    string    `json:"title,omitempty"`
	TLSSHA   string    `json:"tls_sha256,omitempty"`
	TLSIss   string    `json:"tls_issuer,omitempty"`
	TLSExp   time.Time `json:"tls_not_after,omitzero"`
	TLSProb  string    `json:"tls_problem,omitempty"`
	Tech     []string  `json:"tech,omitempty"`
	Sources  []string  `json:"sources,omitempty"`
}

// Live is true for hosts that answer: resolved, not a wildcard match.
func (s HostSnap) Live() bool { return s.Status == string(resolve.StatusResolved) && !s.Wildcard }

// Snap extracts a HostSnap from a host.
func Snap(h *engine.Host) HostSnap {
	s := HostSnap{Name: h.Name, Status: string(h.Status), Dangling: h.Dangling, Wildcard: h.Wildcard != "", Hosting: h.Hosting(), Sources: slices.Clone(h.Sources)}
	for _, ip := range append(slices.Clone(h.IPv4), h.IPv6...) {
		s.IPs = append(s.IPs, ip.String())
	}
	sort.Strings(s.IPs)
	if n := len(h.CNAMEs); n > 0 {
		s.CNAME = h.CNAMEs[n-1]
	}
	if h.Web != nil {
		if p := h.Web.Primary(); p != nil {
			s.HTTP, s.Title = p.Status, p.Title
			for _, t := range p.Tech {
				s.Tech = append(s.Tech, t.Name)
			}
			sort.Strings(s.Tech)
			s.Tech = slices.Compact(s.Tech)
		}
		if t := h.Web.TLS; t != nil {
			s.TLSSHA, s.TLSIss, s.TLSExp, s.TLSProb = t.SHA256, t.IssuerOrg, t.NotAfter, t.Problem
			if s.TLSIss == "" {
				s.TLSIss = t.Issuer
			}
		}
	}
	return s
}

// Change is one host's difference between scans.
type Change struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`              // new, back, gone, changed
	Details []string `json:"details,omitempty"` // human readable
}

// Changes is the result of comparing a scan with the baseline.
type Changes struct {
	New     []Change `json:"new"`     // live now, never seen before
	Back    []Change `json:"back"`    // live now, dead in the baseline
	Gone    []Change `json:"gone"`    // live in the baseline, no longer answering
	Changed []Change `json:"changed"` // live in both, something differs
}

// Total counts all changes.
func (c Changes) Total() int { return len(c.New) + len(c.Back) + len(c.Gone) + len(c.Changed) }

// Summary is a short line such as "3 new, 1 gone, 2 changed".
func (c Changes) Summary() string {
	var parts []string
	add := func(n int, s string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	add(len(c.New), "new")
	add(len(c.Back), "back")
	add(len(c.Gone), "gone")
	add(len(c.Changed), "changed")
	if len(parts) == 0 {
		return "no changes"
	}
	return strings.Join(parts, ", ")
}

// Diff compares current hosts with a baseline. Hosts still pending in the
// current scan are skipped, and a host is only "gone" when the current
// scan has a final answer for it (or the scan is complete and never saw
// it), so a partial scan never invents removals.
func Diff(base *Baseline, cur map[string]HostSnap, final map[string]bool, complete bool) Changes {
	var c Changes
	if base == nil {
		return c
	}
	for name, now := range cur {
		if !final[name] {
			continue
		}
		old, seen := base.Hosts[name]
		_, everSeen := base.FirstSeen[name]
		switch {
		case now.Live() && !seen && !everSeen:
			c.New = append(c.New, Change{Name: name, Kind: "new"})
		case now.Live() && !old.Live():
			c.Back = append(c.Back, Change{Name: name, Kind: "back", Details: []string{"was " + statusWord(old, seen)}})
		case !now.Live() && seen && old.Live():
			c.Gone = append(c.Gone, Change{Name: name, Kind: "gone", Details: []string{"now " + statusWord(now, true)}})
		case now.Live() && old.Live():
			if d := details(old, now); len(d) > 0 {
				c.Changed = append(c.Changed, Change{Name: name, Kind: "changed", Details: d})
			}
		}
	}
	if complete {
		for name, old := range base.Hosts {
			if _, ok := cur[name]; !ok && old.Live() {
				c.Gone = append(c.Gone, Change{Name: name, Kind: "gone", Details: []string{"not seen in this scan"}})
			}
		}
	}
	for _, l := range [][]Change{c.New, c.Back, c.Gone, c.Changed} {
		sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	}
	return c
}

func statusWord(s HostSnap, seen bool) string {
	switch {
	case !seen:
		return "unknown"
	case s.Wildcard:
		return "a wildcard match"
	case s.Dangling:
		return "a dangling CNAME"
	}
	return s.Status
}

func details(old, now HostSnap) []string {
	var d []string
	if !slices.Equal(old.IPs, now.IPs) {
		added, removed := setDiff(old.IPs, now.IPs)
		d = append(d, "addresses "+plusMinus(added, removed))
	}
	if old.CNAME != now.CNAME {
		d = append(d, fmt.Sprintf("CNAME %s → %s", orDash(old.CNAME), orDash(now.CNAME)))
	}
	if old.Hosting != now.Hosting && old.Hosting != "" && now.Hosting != "" {
		d = append(d, fmt.Sprintf("hosting %s → %s", old.Hosting, now.Hosting))
	}
	if old.HTTP != now.HTTP && (old.HTTP != 0 || now.HTTP != 0) {
		d = append(d, fmt.Sprintf("HTTP %s → %s", httpWord(old.HTTP), httpWord(now.HTTP)))
	}
	if old.Title != now.Title && old.Title != "" && now.Title != "" {
		d = append(d, fmt.Sprintf("title %q → %q", trunc(old.Title, 40), trunc(now.Title, 40)))
	}
	switch {
	case old.TLSSHA != "" && now.TLSSHA != "" && old.TLSSHA != now.TLSSHA:
		if old.TLSIss == now.TLSIss {
			d = append(d, fmt.Sprintf("certificate renewed, expires %s", now.TLSExp.Format("2006-01-02")))
		} else {
			d = append(d, fmt.Sprintf("certificate issuer %s → %s", orDash(old.TLSIss), orDash(now.TLSIss)))
		}
	case old.TLSSHA == "" && now.TLSSHA != "":
		d = append(d, "HTTPS now available")
	case old.TLSSHA != "" && now.TLSSHA == "":
		d = append(d, "HTTPS no longer answers")
	}
	if old.TLSProb != now.TLSProb {
		switch {
		case now.TLSProb == "":
			d = append(d, "TLS problem fixed ("+old.TLSProb+")")
		default:
			d = append(d, "TLS problem: "+now.TLSProb)
		}
	}
	if added, removed := setDiff(old.Tech, now.Tech); len(added)+len(removed) > 0 && len(old.Tech) > 0 {
		d = append(d, "tech "+plusMinus(added, removed))
	}
	return d
}

func setDiff(old, now []string) (added, removed []string) {
	for _, x := range now {
		if !slices.Contains(old, x) {
			added = append(added, x)
		}
	}
	for _, x := range old {
		if !slices.Contains(now, x) {
			removed = append(removed, x)
		}
	}
	return
}

func plusMinus(added, removed []string) string {
	var p []string
	for _, a := range added {
		p = append(p, "+"+a)
	}
	for _, r := range removed {
		p = append(p, "-"+r)
	}
	return strings.Join(p, " ")
}

func httpWord(n int) string {
	if n == 0 {
		return "no answer"
	}
	return fmt.Sprint(n)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// SnapAll builds snapshots and the set of hosts with a final answer.
func SnapAll(hosts map[string]*engine.Host) (map[string]HostSnap, map[string]bool) {
	cur := make(map[string]HostSnap, len(hosts))
	final := make(map[string]bool, len(hosts))
	for n, h := range hosts {
		cur[n] = Snap(h)
		final[n] = h.Status != resolve.StatusPending && h.Probe != engine.ProbeQueued
	}
	return cur, final
}
