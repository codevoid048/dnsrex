package active

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// envWords are environment names that commonly swap for each other:
// finding dev-api suggests staging-api and test-api.
var envWords = []string{"dev", "test", "stage", "staging", "prod", "qa", "uat", "preprod", "sandbox", "demo", "beta", "int", "internal", "old", "new"}

// affixWords are joined to existing labels with a dash or as a new label.
var affixWords = []string{
	"dev", "test", "staging", "stage", "prod", "qa", "uat", "api", "admin", "beta", "internal",
	"old", "new", "v1", "v2", "app", "web", "portal", "cdn", "static", "auth", "sso",
	"vpn", "git", "ci", "docs", "status", "demo", "sandbox", "preprod", "backup", "eu", "us",
}

var digitsRe = regexp.MustCompile(`[0-9]+`)

// PermuteOptions bounds permutation output.
type PermuteOptions struct {
	Max   int               // candidate cap, default 100k
	Known func(string) bool // names already known or tried; skipped
}

// Permute derives candidate names from names already found under root.
// Output is deterministic and ordered by expected yield, so a cap keeps
// the most promising candidates:
//
//  1. number steps: api1 -> api2, api3; web01 -> web02
//  2. environment swaps: dev-api -> staging-api, test-api
//  3. words mined from the found names, joined with a dash
//  4. common words joined with a dash: api -> api-dev, dev-api
//  5. common words as a new label: api -> dev.api
func Permute(seeds []string, root string, opt PermuteOptions) []string {
	if opt.Max <= 0 {
		opt.Max = 100_000
	}
	known := opt.Known
	if known == nil {
		known = func(string) bool { return false }
	}
	suffix := "." + root

	// Each seed contributes its first label and the rest of the name.
	type seed struct{ first, rest string }
	var ss []seed
	seen := map[string]bool{}
	for _, s := range seeds {
		if !strings.HasSuffix(s, suffix) {
			continue
		}
		sub := strings.TrimSuffix(s, suffix)
		first, rest, _ := strings.Cut(sub, ".")
		if rest == "" {
			rest = root
		} else {
			rest += suffix
		}
		k := first + "." + rest
		if first != "" && !seen[k] {
			seen[k] = true
			ss = append(ss, seed{first, rest})
		}
	}
	sort.Slice(ss, func(i, j int) bool { return ss[i].first+"."+ss[i].rest < ss[j].first+"."+ss[j].rest })

	out := make([]string, 0, min(opt.Max, 4096))
	emitted := map[string]bool{}
	add := func(label, rest string) bool {
		if len(out) >= opt.Max {
			return false
		}
		if !validLabel(label) {
			return true
		}
		name := label + "." + rest
		if len(name) > 253 || emitted[name] || known(name) {
			return true
		}
		emitted[name] = true
		out = append(out, name)
		return true
	}

	// 1. number steps.
	for _, s := range ss {
		for _, loc := range digitsRe.FindAllStringIndex(s.first, -1) {
			numStr := s.first[loc[0]:loc[1]]
			n, err := strconv.Atoi(numStr)
			if err != nil || n > 1_000_000 {
				continue
			}
			for d := -2; d <= 3; d++ {
				m := n + d
				if d == 0 || m < 0 {
					continue
				}
				ms := strconv.Itoa(m)
				if len(ms) < len(numStr) { // keep zero padding: 01 -> 02
					ms = strings.Repeat("0", len(numStr)-len(ms)) + ms
				}
				if !add(s.first[:loc[0]]+ms+s.first[loc[1]:], s.rest) {
					return out
				}
			}
		}
	}

	// 2. environment swaps on dash separated tokens.
	isEnv := map[string]bool{}
	for _, e := range envWords {
		isEnv[e] = true
	}
	for _, s := range ss {
		toks := strings.Split(s.first, "-")
		for i, t := range toks {
			if !isEnv[t] {
				continue
			}
			for _, e := range envWords {
				if e == t {
					continue
				}
				c := append([]string(nil), toks...)
				c[i] = e
				if !add(strings.Join(c, "-"), s.rest) {
					return out
				}
			}
		}
	}

	// 3 and 4. dash joins with mined words, then common words.
	firsts := make([]string, len(ss))
	for i, s := range ss {
		firsts[i] = s.first
	}
	mined := minedWords(firsts, 40)
	for _, words := range [][]string{mined, affixWords} {
		for _, s := range ss {
			for _, w := range words {
				if w == s.first {
					continue
				}
				if !add(s.first+"-"+w, s.rest) || !add(w+"-"+s.first, s.rest) {
					return out
				}
			}
		}
	}

	// 5. a new label in front: api.example.com -> dev.api.example.com.
	for _, s := range ss {
		for _, w := range affixWords {
			if !add(w, s.first+"."+s.rest) {
				return out
			}
		}
	}
	return out
}

// minedWords returns dash separated tokens that appear in at least two
// found labels, most frequent first: the target's own vocabulary.
func minedWords(labels []string, limit int) []string {
	count := map[string]int{}
	for _, l := range labels {
		seen := map[string]bool{}
		for _, t := range strings.Split(l, "-") {
			t = strings.Trim(t, "0123456789")
			if len(t) < 2 || seen[t] {
				continue
			}
			seen[t] = true
			count[t]++
		}
	}
	var words []string
	for w, c := range count {
		if c >= 2 {
			words = append(words, w)
		}
	}
	sort.Slice(words, func(i, j int) bool {
		if count[words[i]] != count[words[j]] {
			return count[words[i]] > count[words[j]]
		}
		return words[i] < words[j]
	})
	if len(words) > limit {
		words = words[:limit]
	}
	return words
}
