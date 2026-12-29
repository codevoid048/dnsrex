// Package netsafe enforces outbound network policy for HTTP clients:
// connections to non-public addresses are refused at connect time, and
// response bodies are size capped.
//
// The check runs in net.Dialer.Control, which sees the concrete IP being
// dialled after DNS resolution. That covers redirects (every hop dials
// through the same dialer) and DNS rebinding (the resolved IP is checked,
// not the hostname).
package netsafe

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// ErrBlocked is returned when a connection targets a non-public address.
var ErrBlocked = errors.New("netsafe: destination address is not public")

// ErrTooLarge is returned when a response body exceeds its cap.
var ErrTooLarge = errors.New("netsafe: response body exceeds size cap")

// Extra special-purpose ranges not covered by netip's helpers.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT, RFC 6598
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, includes broadcast
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("fc00::/7"),        // unique local
}

// IsBlocked reports whether ip must not be connected to. IPv4-mapped IPv6
// addresses are unmapped first so ::ffff:127.0.0.1 is treated as loopback.
func IsBlocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Policy decides whether an address may be dialled. Tests can substitute a
// permissive policy; production code uses DefaultPolicy.
type Policy func(netip.Addr) bool

// DefaultPolicy allows only public addresses.
func DefaultPolicy(ip netip.Addr) bool { return !IsBlocked(ip) }

// Dialer returns a dialer that enforces allow at connect time.
func Dialer(allow Policy, timeout time.Duration) *net.Dialer {
	if allow == nil {
		allow = DefaultPolicy
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("%w: unparseable %q", ErrBlocked, address)
			}
			if !allow(ap.Addr()) {
				return fmt.Errorf("%w: %s", ErrBlocked, ap.Addr())
			}
			return nil
		},
	}
}

// LimitReader wraps r so reads beyond max bytes fail with ErrTooLarge
// instead of silently truncating.
func LimitReader(r io.Reader, max int64) io.Reader {
	return &limitedReader{r: r, left: max}
}

type limitedReader struct {
	r    io.Reader
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		// Probe one byte to tell "exactly at cap" from "over cap".
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			return 0, ErrTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
