package probe

// SetPortsForTest points the default HTTPS and HTTP ports at local test
// servers. It exists for tests in other packages; production code never
// calls it.
func SetPortsForTest(p *Prober, httpsPort, httpPort int) {
	p.httpsPort, p.httpPort = httpsPort, httpPort
}
