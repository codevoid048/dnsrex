# Changelog

Notable changes to dnsrex, newest first. Versions follow
[Semantic Versioning](https://semver.org). The section for a version is
used as its GitHub release notes.

## v0.7.0 (2026-12-29)

- Five new passive sources, none of which needs an API key: the Wayback
  Machine (names from archived pages, often old hosts nothing else lists),
  HackerTarget, Anubis, subdomain.center and THC. Set
  `HACKERTARGET_API_KEY` for more than HackerTarget's free daily lookups.
- `←` and `→` switch between views, like `tab` and `shift+tab`.
- The start screen lists sources several per line, so it fits an 80x24
  terminal.

## v0.6.0 (2026-12-29)

First public release.

- Passive discovery from certificate transparency (crt.sh, Cert Spotter,
  Shodan CT) and from names found in DNS records, certificates and pages.
- Resolution with wildcard and dangling CNAME checks, HTTP and TLS probing,
  RDAP registration data and email security records (SPF, DMARC, MTA-STS).
- Terminal UI with Hosts, Domain, Sources, Log, Insights and Changes views.
  Type the domain on the start screen, or pass it on the command line.
- Active discovery behind a per-scan prompt: zone transfer, NSEC walking,
  wordlist brute force, deeper levels and permutations of found names.
- Checks the DNS server before brute force and skips it when the server
  times out on names that do not exist, with the fix in the Log.
- Scan history in a local SQLite file, saved while the scan runs. The
  Changes view shows new, gone and changed hosts; saved scans open from
  the start screen without scanning again.
- JSON, CSV and NDJSON output for scripts.
- Runs on Linux, macOS and Windows.
