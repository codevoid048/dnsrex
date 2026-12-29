//go:build windows

package resolve

import (
	"errors"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemServers returns the DNS servers of the network adapters that are
// up, as Windows reports them (the list ipconfig /all shows).
func systemServers() ([]string, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_FRIENDLY_NAME
	size := uint32(16 << 10)
	for range 4 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue // size now holds what is needed
		}
		if err != nil {
			return nil, fmt.Errorf("list network adapters: %w (set DNS servers with --resolvers)", err)
		}
		var addrs []netip.Addr
		for a := first; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp {
				continue
			}
			for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
				if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok {
					addrs = append(addrs, ip)
				}
			}
		}
		servers := usableServers(addrs)
		if len(servers) == 0 {
			return nil, errors.New("no DNS servers on any active network adapter (set them with --resolvers)")
		}
		return servers, nil
	}
	return nil, errors.New("list network adapters: buffer size keeps changing (set DNS servers with --resolvers)")
}
