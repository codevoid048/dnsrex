package rdap

import (
	"errors"
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/hackerone.json")
	if err != nil {
		t.Fatal(err)
	}
	info, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if info.Domain != "hackerone.com" || info.Registrar != "Cloudflare, Inc." || info.RegistrarIANA != "1910" {
		t.Errorf("identity: %+v", info)
	}
	if info.Created.Year() != 2007 || info.Expires.IsZero() || info.Updated.IsZero() {
		t.Errorf("dates: %+v", info)
	}
	if !info.DNSSEC || len(info.Nameservers) != 2 || info.Nameservers[0] != "a.ns.hackerone.com" {
		t.Errorf("dns: %+v", info)
	}
	if len(info.Status) == 0 {
		t.Error("status missing")
	}
}

func TestParseSanitises(t *testing.T) {
	b := []byte(`{"ldhName":"x.com","entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Evil\u001b]0;pwned\u0007 Corp\u202e"]]]}]}`)
	info, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if info.Registrar != "Evil]0;pwned Corp" {
		t.Errorf("registrar not sanitised: %q", info.Registrar)
	}
}

func TestServerFor(t *testing.T) {
	b, err := os.ReadFile("testdata/bootstrap.json")
	if err != nil {
		t.Fatal(err)
	}
	u, err := ServerFor(b, "hackerone.com")
	if err != nil || u != "https://rdap.verisign.com/com/v1/" {
		t.Errorf("com: %q %v", u, err)
	}
	if _, err := ServerFor(b, "scanme.sh"); !errors.Is(err, ErrNoServer) {
		t.Errorf("sh: %v, want ErrNoServer", err)
	}
}
