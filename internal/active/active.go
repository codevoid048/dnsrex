// Package active holds the building blocks of active discovery: wordlists,
// name permutations, candidate checks, resolver sanity checks, zone
// transfers and NSEC walking. Everything here sends traffic to the target's
// DNS infrastructure, so the engine only uses it when the user has
// explicitly confirmed they own or may test the domain.
package active

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/codevoid048/dnsrex/internal/resolve"
)

// The built-in list is SecLists' subdomains-top1million-20000 (MIT, see
// words.LICENSE), filtered to valid DNS labels and de-duplicated. It is
// ordered by frequency, so the first entries are the most common.
//
//go:embed words.txt
var builtinWords string

// Wordlist is a list of subdomain words, streamed so multi-million line
// files never sit in memory.
type Wordlist struct {
	Name  string
	n     int
	words []string // built-in lists only
	path  string   // file lists only
}

// Len is the number of valid words.
func (w *Wordlist) Len() int { return w.n }

var builtinOnce = sync.OnceValue(func() []string {
	var out []string
	for _, l := range strings.Split(builtinWords, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
})

// Builtin returns the embedded list.
func Builtin() *Wordlist {
	w := builtinOnce()
	return &Wordlist{Name: fmt.Sprintf("built-in (%d words)", len(w)), n: len(w), words: w}
}

// BuiltinTop returns the n most common built-in words, used for recursive
// brute force below busy sub-levels where the full list would cost too much.
func BuiltinTop(n int) *Wordlist {
	w := builtinOnce()
	n = min(n, len(w))
	return &Wordlist{Name: fmt.Sprintf("built-in top %d", n), n: n, words: w[:n]}
}

// Limits for user supplied wordlists.
const (
	MaxWordlistBytes = 1 << 30 // 1 GiB
	MaxWords         = 50_000_000
	maxLine          = 256
)

// FromFile opens a local wordlist. It reads the file once to validate and
// count it; Each streams it again. Invalid lines are skipped, not fatal,
// because public lists often contain a few junk entries.
func FromFile(path string) (*Wordlist, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > MaxWordlistBytes {
		return nil, fmt.Errorf("wordlist is larger than %d MiB", MaxWordlistBytes>>20)
	}
	w := &Wordlist{path: path}
	if err := w.scan(func(string) bool { w.n++; return w.n < MaxWords }); err != nil {
		return nil, err
	}
	if w.n == 0 {
		return nil, errors.New("wordlist has no valid entries")
	}
	w.Name = fmt.Sprintf("%s (%d words)", path, w.n)
	return w, nil
}

// Each calls fn for every word until fn returns false.
func (w *Wordlist) Each(fn func(string) bool) error {
	if w.path == "" {
		for _, s := range w.words {
			if !fn(s) {
				return nil
			}
		}
		return nil
	}
	return w.scan(fn)
}

func (w *Wordlist) scan(fn func(string) bool) error {
	f, err := os.Open(w.path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	n := 0
	for sc.Scan() {
		line := strings.ToLower(strings.TrimSpace(sc.Text()))
		if len(line) > maxLine || !ValidWord(line) {
			continue
		}
		if n++; n > MaxWords || !fn(line) {
			return nil
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		return fmt.Errorf("wordlist has a line longer than 64 KiB; is it a text file?")
	}
	return sc.Err()
}

// ValidWord accepts one or more dot separated LDH labels, so lists that
// contain entries like "www.dev" work. Underscores are not allowed: they
// never appear in host names that resolve to addresses.
func ValidWord(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !validLabel(l) {
			return false
		}
	}
	return true
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Exists checks a candidate with a single A query: true when the answer
// carries an address or a CNAME. A CNAME to a missing target (NXDOMAIN
// with a CNAME in the answer) counts: dangling records are takeover leads.
// Names that only exist as empty non-terminals or with other record types
// are not hits: brute force looks for hosts.
func Exists(ctx context.Context, r *resolve.Resolver, name string) (bool, error) {
	a, err := Check(ctx, r, name)
	return a == Found, err
}

// Answer classifies a candidate lookup.
type Answer int

const (
	Missing  Answer = iota // NXDOMAIN, or an answer we cannot use
	Found                  // A or CNAME answer (dangling CNAMEs included)
	NodeOnly               // the name exists but has no address: NOERROR with no answer
)

// Check looks a candidate up with one A query. NodeOnly marks empty
// non-terminals (RFC 8020: a name with children but no records answers
// NOERROR, not NXDOMAIN) and names with only other record types; both
// hint that deeper names exist.
//
// Online signers with compact denial (Cloudflare and others) answer
// NOERROR for names that do not exist too, but mark them with an NXNAME
// type in the NSEC record, so the query sets DNSSEC OK to see it.
func Check(ctx context.Context, r *resolve.Resolver, name string) (Answer, error) {
	resp, err := r.ExchangeDNSSEC(ctx, name, dns.TypeA)
	if err != nil {
		return Missing, err
	}
	switch resp.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	case dns.RcodeServerFailure, dns.RcodeRefused:
		// No answer either way: count it as a failed lookup so it is retried.
		return Missing, fmt.Errorf("%s: %s", name, dns.RcodeToString[resp.Rcode])
	default:
		return Missing, nil
	}
	for _, rr := range resp.Answer {
		switch rr.(type) {
		case *dns.A, *dns.CNAME:
			return Found, nil
		}
	}
	if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) == 0 && !nxname(resp, name) {
		return NodeOnly, nil
	}
	return Missing, nil
}

// nxname reports a compact denial proof that name does not exist: an NSEC
// owned by name whose type bitmap lists NXNAME.
func nxname(resp *dns.Msg, name string) bool {
	for _, rr := range resp.Ns {
		if v, ok := rr.(*dns.NSEC); ok && strings.EqualFold(strings.TrimSuffix(v.Hdr.Name, "."), name) && slices.Contains(v.TypeBitMap, dns.TypeNXNAME) {
			return true
		}
	}
	return false
}

// FakesNoData reports whether names that cannot exist under root answer
// NOERROR instead of NXDOMAIN (some signers and filtering resolvers do),
// which makes NodeOnly answers meaningless there.
func FakesNoData(ctx context.Context, r *resolve.Resolver, root string) bool {
	for i := 0; i < 3; i++ {
		a, err := Check(ctx, r, fmt.Sprintf("dnsrex-ent-%016x.%s", rand.Uint64(), root))
		if err == nil && a != Missing {
			return true
		}
	}
	return false
}

// ResolverLies reports whether r answers for names that cannot exist. Some
// ISP and "security" resolvers rewrite NXDOMAIN into an ad or block page;
// brute forcing through them would make every candidate look real.
func ResolverLies(ctx context.Context, r *resolve.Resolver) (bool, string) {
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("dnsrex-nx-%016x.com", rand.Uint64())
		ok, err := Exists(ctx, r, name)
		if err != nil {
			continue
		}
		if ok {
			return true, name
		}
	}
	return false, ""
}

// SlowForMissing reports whether r fails (times out or errors) on most
// names that do not exist under root. Some setups, such as systemd-resolved
// with DNS-over-TLS, never answer NXDOMAIN; nearly every brute force lookup
// then fails after a full timeout. The probes run at once, so the check
// costs at most one lookup's worth of retries.
func SlowForMissing(ctx context.Context, r *resolve.Resolver, root string) bool {
	const probes = 5
	var failed atomic.Int32
	var wg sync.WaitGroup
	for range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := Exists(ctx, r, fmt.Sprintf("zz%016x.%s", rand.Uint64(), root)); err != nil {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	return ctx.Err() == nil && failed.Load() > probes/2
}

// WildcardCache answers "does this parent have a wildcard?" for candidate
// pre-filtering, using the candidate resolver and two random A lookups per
// parent. The resolve stage still applies the full wildcard check to every
// hit; this only avoids spending queries under wildcard parents.
type WildcardCache struct {
	r  *resolve.Resolver
	g  singleflight.Group
	mu sync.Mutex
	m  map[string]bool
}

// NewWildcardCache builds a cache that queries through r.
func NewWildcardCache(r *resolve.Resolver) *WildcardCache {
	return &WildcardCache{r: r, m: map[string]bool{}}
}

// Is reports whether parent answers for random labels.
func (w *WildcardCache) Is(ctx context.Context, parent string) bool {
	w.mu.Lock()
	v, ok := w.m[parent]
	w.mu.Unlock()
	if ok {
		return v
	}
	res, _, _ := w.g.Do(parent, func() (any, error) {
		wild := false
		for i := 0; i < 2 && !wild; i++ {
			wild, _ = Exists(ctx, w.r, fmt.Sprintf("zz%016x.%s", rand.Uint64(), parent))
		}
		if ctx.Err() == nil {
			w.mu.Lock()
			w.m[parent] = wild
			w.mu.Unlock()
		}
		return wild, nil
	})
	return res.(bool)
}
