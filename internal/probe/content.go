package probe

import (
	"bytes"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"

	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// extractTitle returns the first <title>, decoded to UTF-8 using the
// declared or sniffed charset, sanitised and whitespace collapsed.
func extractTitle(body []byte, contentType string) string {
	var r io.Reader = bytes.NewReader(body)
	if cr, err := charset.NewReader(r, contentType); err == nil {
		r = cr
	}
	z := html.NewTokenizer(r)
	z.SetMaxBuf(4*len(body) + 4096) // bounded: decoding can expand bytes at most ~3x
	for {
		switch z.Next() {
		case html.ErrorToken:
			return ""
		case html.StartTagToken:
			name, _ := z.TagName()
			if string(name) != "title" {
				continue
			}
			var b strings.Builder
			for z.Next() == html.TextToken {
				b.Write(z.Text())
				if b.Len() > 4096 {
					break
				}
			}
			return textsafe.Clean(strings.Join(strings.Fields(b.String()), " "), 200)
		}
	}
}

// Tech is one detected technology.
type Tech struct {
	Name       string   `json:"name"`
	Version    string   `json:"version,omitempty"`
	Categories []string `json:"categories,omitempty"`
}

var (
	wapOnce sync.Once
	wap     *wappalyzer.Wappalyze
)

// detectTech runs the Wappalyzer fingerprints over headers and body. The
// fingerprint set is compiled once, on first use, so scans with probing
// disabled never pay for it.
func detectTech(h http.Header, body []byte) []Tech {
	wapOnce.Do(func() {
		w, err := wappalyzer.New()
		if err == nil {
			wap = w
		}
	})
	if wap == nil {
		return nil
	}
	found := wap.FingerprintWithInfo(map[string][]string(h), body)
	out := make([]Tech, 0, len(found))
	for key, info := range found {
		name, version, _ := strings.Cut(key, ":")
		t := Tech{Name: textsafe.Clean(name, 80), Version: textsafe.Clean(version, 40)}
		for _, c := range info.Categories {
			t.Categories = append(t.Categories, textsafe.Clean(c, 60))
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
