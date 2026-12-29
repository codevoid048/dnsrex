package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/codevoid048/dnsrex/internal/target"
	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// Hop is one redirect response.
type Hop struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
}

// Response is the outcome of one request.
type Response struct {
	URL         string   `json:"url"`
	Status      int      `json:"status,omitempty"`
	Proto       string   `json:"proto,omitempty"` // negotiated HTTP version, e.g. HTTP/2.0
	FinalURL    string   `json:"final_url,omitempty"`
	Redirects   []Hop    `json:"redirects,omitempty"`
	OffScope    string   `json:"off_scope_redirect,omitempty"` // Location not followed
	Linked      []string `json:"linked_hosts,omitempty"`       // in-scope names referenced by the response
	Title       string   `json:"title,omitempty"`
	Server      string   `json:"server,omitempty"`
	PoweredBy   string   `json:"powered_by,omitempty"`
	ContentType string   `json:"content_type,omitempty"`
	BodyBytes   int      `json:"body_bytes,omitempty"`
	Truncated   bool     `json:"body_truncated,omitempty"`
	TimeMS      int64    `json:"time_ms,omitempty"`
	HSTS        string   `json:"hsts,omitempty"`
	CSP         bool     `json:"csp,omitempty"`
	XFO         string   `json:"x_frame_options,omitempty"`
	Tech        []Tech   `json:"tech,omitempty"`
	Err         string   `json:"error,omitempty"`
}

// fetch performs one GET, following redirects only within scope. It also
// returns the TLS state of the first hop so the probed host's own
// certificate is reported even when it redirects elsewhere.
func (p *Prober) fetch(ctx context.Context, rawURL string) (*Response, *tls.ConnectionState) {
	r := &Response{URL: rawURL}
	var firstTLS *tls.ConnectionState
	client := &http.Client{
		Transport: p.tr,
		Timeout:   p.opt.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			prev := req.Response
			if prev != nil {
				r.Redirects = append(r.Redirects, Hop{URL: textsafe.Clean(via[len(via)-1].URL.String(), 300), Status: prev.StatusCode})
				if len(via) == 1 && prev.TLS != nil {
					firstTLS = prev.TLS
				}
			}
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if !target.InScope(strings.ToLower(req.URL.Hostname()), p.opt.Root) {
				r.OffScope = textsafe.Clean(req.URL.String(), 300)
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		r.Err = textsafe.Clean(err.Error(), 200)
		return r, nil
	}
	req.Header.Set("User-Agent", p.opt.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		r.Err = textsafe.Clean(errText(err), 200)
		return r, firstTLS
	}
	defer resp.Body.Close()
	r.TimeMS = time.Since(start).Milliseconds()
	if firstTLS == nil {
		firstTLS = resp.TLS
	}

	r.Status = resp.StatusCode
	r.Proto = resp.Proto
	r.FinalURL = textsafe.Clean(resp.Request.URL.String(), 300)
	// When a redirect was not followed, the last recorded hop is the
	// response we are holding; do not list it twice.
	if n := len(r.Redirects); n > 0 && r.Redirects[n-1].URL == r.FinalURL && r.Redirects[n-1].Status == r.Status {
		r.Redirects = r.Redirects[:n-1]
	}
	if r.FinalURL == rawURL {
		r.FinalURL = ""
	}

	h := resp.Header
	r.Server = textsafe.Clean(h.Get("Server"), 100)
	r.PoweredBy = textsafe.Clean(h.Get("X-Powered-By"), 100)
	r.ContentType = textsafe.Clean(h.Get("Content-Type"), 100)
	r.HSTS = textsafe.Clean(h.Get("Strict-Transport-Security"), 200)
	r.CSP = h.Get("Content-Security-Policy") != ""
	r.XFO = textsafe.Clean(h.Get("X-Frame-Options"), 40)

	// The transport decompresses gzip transparently, so this cap bounds
	// decompressed bytes and defuses compression bombs.
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.opt.MaxBody+1))
	if int64(len(body)) > p.opt.MaxBody {
		body, r.Truncated = body[:p.opt.MaxBody], true
	}
	r.BodyBytes = len(body)
	if err != nil && len(body) == 0 {
		r.Err = textsafe.Clean("reading body: "+errText(err), 200)
	}
	if looksHTML(r.ContentType, body) {
		r.Title = extractTitle(body, r.ContentType)
	}
	r.Tech = detectTech(h, body)
	r.Linked = p.linkedHosts(h, body, r.ContentType)
	return r, firstTLS
}

// maxLinked caps names taken from one response.
const maxLinked = 100

// linkedHosts finds in-scope host names in headers that commonly name
// other hosts (Location, CSP, CORS, Link) and in text bodies: HTML, script,
// JSON and XML often reference API, asset and auth hosts by name.
func (p *Prober) linkedHosts(h http.Header, body []byte, contentType string) []string {
	if p.hostRe == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	scan := func(s []byte) {
		for _, m := range p.hostRe.FindAll(s, -1) {
			if len(out) >= maxLinked {
				return
			}
			n := strings.ToLower(strings.TrimLeft(string(m), "."))
			if !seen[n] && len(n) <= 253 {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	for _, k := range []string{"Location", "Content-Security-Policy", "Content-Security-Policy-Report-Only", "Access-Control-Allow-Origin", "Link"} {
		for _, v := range h.Values(k) {
			scan([]byte(v))
		}
	}
	ct := strings.ToLower(contentType)
	if strings.HasPrefix(ct, "text/") || strings.Contains(ct, "javascript") || strings.Contains(ct, "json") || strings.Contains(ct, "xml") || looksHTML(ct, body) {
		scan(body)
	}
	return out
}

func looksHTML(contentType string, body []byte) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "html") || strings.Contains(ct, "xml") {
		return true
	}
	if ct != "" && !strings.HasPrefix(ct, "text/plain") {
		return false
	}
	return strings.Contains(strings.ToLower(string(body[:min(len(body), 1024)])), "<html")
}
