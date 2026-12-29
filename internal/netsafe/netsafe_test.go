package netsafe

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
)

func TestIsBlocked(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.8.9.10", "10.0.0.1", "172.16.5.4", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
		"192.0.2.1", "198.18.0.1", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1",
		"ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
		"2001:db8::1",
	}
	for _, s := range blocked {
		if !IsBlocked(netip.MustParseAddr(s)) {
			t.Errorf("IsBlocked(%s) = false, want true", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "104.16.99.52", "2606:4700::6810:6334", "::ffff:8.8.8.8"}
	for _, s := range allowed {
		if IsBlocked(netip.MustParseAddr(s)) {
			t.Errorf("IsBlocked(%s) = true, want false", s)
		}
	}
	if !IsBlocked(netip.Addr{}) {
		t.Error("zero Addr must be blocked")
	}
}

func TestDialerControl(t *testing.T) {
	d := Dialer(nil, 0)
	for _, addr := range []string{"127.0.0.1:80", "[::ffff:127.0.0.1]:80", "[::1]:443", "169.254.169.254:80"} {
		err := d.Control("tcp", addr, nil)
		if !errors.Is(err, ErrBlocked) {
			t.Errorf("Control(%s) = %v, want ErrBlocked", addr, err)
		}
	}
	if err := d.Control("tcp", "1.1.1.1:443", nil); err != nil {
		t.Errorf("Control(public) = %v", err)
	}
}

func TestLimitReader(t *testing.T) {
	b, err := io.ReadAll(LimitReader(strings.NewReader("12345"), 5))
	if err != nil || string(b) != "12345" {
		t.Fatalf("at cap: %q %v", b, err)
	}
	_, err = io.ReadAll(LimitReader(bytes.NewReader(make([]byte, 6)), 5))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over cap: %v, want ErrTooLarge", err)
	}
}
