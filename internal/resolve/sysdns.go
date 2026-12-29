package resolve

import (
	"net/netip"
	"slices"
)

// usableServers drops addresses that cannot serve as DNS servers on their
// own: unspecified, link-local (they need an interface zone) and the
// fec0:0:0:ffff::1-3 placeholders Windows lists when IPv6 has no DNS
// server configured. Duplicates are removed, order is kept.
func usableServers(addrs []netip.Addr) []string {
	siteLocal := netip.MustParsePrefix("fec0::/10")
	var out []string
	for _, a := range addrs {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() || a.IsLinkLocalUnicast() || siteLocal.Contains(a) {
			continue
		}
		if s := a.String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
