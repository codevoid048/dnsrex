package resolve

import (
	"net/netip"
	"slices"
	"testing"
)

func TestUsableServers(t *testing.T) {
	var in []netip.Addr
	for _, s := range []string{
		"192.0.2.53", "::", "0.0.0.0", "fe80::1", "fec0:0:0:ffff::1",
		"2001:db8::53", "192.0.2.53", "::ffff:198.51.100.1",
	} {
		in = append(in, netip.MustParseAddr(s))
	}
	got := usableServers(in)
	want := []string{"192.0.2.53", "2001:db8::53", "198.51.100.1"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestSystemServers(t *testing.T) {
	servers, err := systemServers()
	if err != nil {
		t.Skipf("no system DNS configuration here: %v", err)
	}
	if len(servers) == 0 {
		t.Error("no error but no servers")
	}
}
