//go:build !windows

package resolve

import (
	"fmt"

	"github.com/miekg/dns"
)

// systemServers returns the DNS servers in /etc/resolv.conf (Linux, macOS
// and the BSDs).
func systemServers() ([]string, error) {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("read /etc/resolv.conf: %w (set DNS servers with --resolvers)", err)
	}
	return cfg.Servers, nil
}
