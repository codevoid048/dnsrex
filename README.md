# DNSRex

Subdomain discovery for domains you own, in the terminal.

`dnsrex` finds the subdomains of a domain, resolves them, checks what each
one serves over HTTP and TLS, and remembers every scan so the next one can
show what changed. Everything happens in a terminal UI, or as NDJSON for
scripts.

Only scan domains you own or have permission to test.

![dnsrex Hosts view: subdomains of zonetransfer.me with addresses, HTTP status, hosting and a detail pane](docs/hosts.png)

## Features

- Passive discovery from certificate transparency (crt.sh, Cert Spotter,
  Shodan CT), the Wayback Machine, subdomain databases (HackerTarget,
  Anubis, subdomain.center, THC) and names found in DNS records,
  certificates and pages. None of them needs an API key.
- Active discovery, off by default: wordlist brute force, permutations of
  found names, zone transfer (AXFR) and NSEC zone walking.
- DNS resolution with wildcard detection and dangling CNAME checks.
- HTTP and TLS probing: status, title, redirects, server, technologies,
  certificate details and problems.
- RDAP registration data, apex records and email security (SPF, DMARC,
  MTA-STS).
- Scan history in a local SQLite database, with new, gone and changed hosts
  shown after every scan.
- JSON and CSV reports.
- Single static binary, no external tools or cgo.

## Install

Runs on Linux, macOS and Windows.

### Download a binary

Get the archive for your system from the
[latest release](https://github.com/codevoid048/dnsrex/releases/latest),
extract it, and put `dnsrex` (`dnsrex.exe` on Windows) in a folder on your
PATH.

```sh
tar -xzf dnsrex_<version>_linux_amd64.tar.gz
sudo install dnsrex /usr/local/bin/
```

- macOS blocks downloaded programs that are not signed by Apple. Clear the
  flag once with `xattr -d com.apple.quarantine dnsrex`.
- Windows: run `dnsrex.exe` from Windows Terminal. If SmartScreen warns
  about an unknown publisher, choose "More info", then "Run anyway".
- Check a download with `sha256sum --ignore-missing -c checksums.txt`, or
  with `gh attestation verify <file> --repo codevoid048/dnsrex` to confirm
  it was built by this repository's release workflow.

### With Go

Requires Go 1.27 or later.

```sh
go install github.com/codevoid048/dnsrex/cmd/dnsrex@latest
```

Or build from source:

```sh
git clone https://github.com/codevoid048/dnsrex
cd dnsrex
go build -o bin/dnsrex ./cmd/dnsrex
```

## Usage

```sh
dnsrex                          # start screen: type a domain and press enter
dnsrex example.com              # scan right away
dnsrex --json example.com       # NDJSON events, also used when output is piped
dnsrex --out r.json --csv r.csv example.com
dnsrex --active --active-resolvers 1.1.1.1,9.9.9.9 example.com
```

```
$ dnsrex -h
dnsrex 0.7.0: subdomain discovery and probing with a terminal UI

usage:
  dnsrex [flags]            start the TUI and enter a domain there
  dnsrex [flags] <domain>   start scanning immediately

  -active
          brute force, permutations, AXFR and NSEC walk (domains you own only)
  -active-resolvers string
          DNS servers for active discovery lookups (hits are re-checked)
  -concurrency int
          parallel host resolutions (default 50)
  -csv string
          write one CSV row per host to this file when the scan ends
  -db string
          history database (default: dnsrex/history.db in the user data folder, see README)
  -dns-timeout duration
          timeout per DNS query attempt (default 3s)
  -json
          print NDJSON events instead of the TUI (default when not a terminal)
  -no-cache
          bypass the on-disk response cache
  -no-history
          do not read or save scan history
  -no-mine
          do not follow names found in records, certificates and pages
  -no-permute
          with --active, skip permutations of found names
  -no-probe
          do not send HTTP/TLS requests to discovered hosts
  -no-rdap
          skip the RDAP registration lookup
  -out string
          write the full JSON report to this file when the scan ends
  -per-ip int
          maximum concurrent connections to one IP address (default 4)
  -ports string
          extra ports to probe besides 443 and 80, e.g. 8080,8443
  -probe-concurrency int
          hosts probed at once (default 25)
  -probe-timeout duration
          timeout per HTTP request (default 15s)
  -qps int
          maximum DNS queries per second (default 300)
  -resolvers string
          comma separated DNS servers (default: the system's DNS servers)
  -sources string
          comma separated sources to use (crtsh,certspotter,shodan-ct,wayback,hackertarget,anubis,subdomain-center,thc); default all
  -version
          print version and exit
  -wordlist string
          brute force wordlist file (default: built-in 20k list)

environment:
  CERTSPOTTER_API_KEY   optional Cert Spotter key for higher rate limits
  HACKERTARGET_API_KEY  optional HackerTarget key for more than the free daily lookups
```

A domain argument is required when output is not a terminal. Exit codes:
0 if at least one source worked, 1 if all failed, 2 for invalid input.

## Terminal UI

The start screen takes a domain and lets you change settings for the next
scan: probing, extra ports, active discovery, wordlist and sources. Flags set the starting values. Recent scans are listed below;
`enter` or a click opens the saved result without scanning again.

![dnsrex Insights view: zone transfer allowed, untrusted TLS chain, internal addresses in public DNS](docs/insights.png)

During a scan there are six views:

| Key | View | Shows |
| --- | --- | --- |
| `1` | Hosts | live host table with a detail pane: addresses, ASN, CNAME chain, HTTP responses, certificate, CT history |
| `2` | Domain | RDAP, apex DNS records, email security, wildcards, zone transfer and DNSSEC results |
| `3` | Sources | each source and active job with progress and counts |
| `4` | Log | retries, rate limits, warnings |
| `5` | Insights | technologies, issues (dangling CNAMEs, TLS problems, expiring certificates, exposed internal IPs, missing HTTPS) |
| `6` | Changes | difference from the last complete scan |

| Key | Action |
| --- | --- |
| `←` `→`, `tab` `shift+tab` | previous or next view |
| `j` `k`, `↑` `↓` | move |
| `/` | filter by name, IP, title, technology, server, hosting |
| `s` `S` | change sort, reverse |
| `f` | show all, live, web, dead, pending or flagged hosts |
| `w` | show wildcard matches |
| `enter` | zoom the detail pane |
| `y` `Y` `i` | copy name, all names, addresses |
| `e` | export JSON and CSV to the current directory |
| `n` | stop and go back to the start screen |
| `r` | scan again (saved scans) |
| `?` | help |
| `q` | quit |

Flags in the host table: `N` new since the last scan, `D` dangling CNAME,
`T` TLS problem, `I` internal IP in public DNS, `W` wildcard match, `*`
covered by a wildcard certificate.

Scans have no time limit: they run until every source and job is done,
or until you stop them with `n` or `q`. Only single requests time out
(DNS queries, HTTP probes, API calls), so one dead server cannot stall a
scan.

## Active discovery

Active discovery sends many DNS queries to the target's nameservers, so it
is off by default. In the TUI, every scan with it enabled asks for
confirmation first. Headless runs need `--active`.

It runs in this order:

1. Zone checks: AXFR against each nameserver, and DNSSEC denial detection.
   NSEC chains are walked; NSEC3 parameters are reported but not cracked.
2. Brute force of the wordlist at the root, skipped if the root is a
   wildcard.
3. Brute force (top 1,000 words) under busy sub-levels and under names that
   exist without addresses, such as `internal.example.com`.
4. Permutations of found names: number steps, environment swaps, words
   used in the target's own names. A second round runs only if the first
   found something.

A candidate only shows up after the main resolvers confirm it and it is not
explained by a wildcard. Failed lookups are retried once at lower
concurrency.

Before brute force starts, dnsrex looks up a few random names under the
target. Some setups, such as systemd-resolved with `DNSOverTLS=yes`, time out
on names that do not exist instead of answering NXDOMAIN, which makes almost
every wordlist lookup fail. When that happens brute force, recursion and
permutations are skipped and the Log says why. Pick other DNS servers with
`--active-resolvers 1.1.1.1,9.9.9.9` or "active DNS" on the start screen.

## History

Each scan is saved, with the full report, to:

| System | Path |
|---|---|
| Linux, macOS | `~/.local/share/dnsrex/history.db` |
| Windows | `%LocalAppData%\dnsrex\history.db` |

If `XDG_DATA_HOME` is set, `$XDG_DATA_HOME/dnsrex/history.db` is used on
every system. Saving starts when the scan
starts and repeats every 20 seconds, so a crash or a killed process keeps
everything found up to the last save. The last 100 scans per
domain are kept. Names seen before are checked again on every scan, so a
host is reported as gone only when it stops answering. Partial scans are
saved but never used as the baseline. Use `--no-history` to turn this off,
or delete the file to forget everything.

## Security

dnsrex treats everything it receives as untrusted.

- Input must be a registrable domain. IPs, URLs and public suffixes are
  rejected.
- HTTP connections go only to addresses the scan resolved. Each connection
  is checked at connect time, so redirects and DNS rebinding cannot reach
  loopback, private, link-local or other non-public addresses. Redirects
  are followed only within the target domain.
- Response bodies are capped at 1 MiB after decompression.
- Remote text is stripped of control, escape and bidi characters before it
  is shown. CSV cells that could be read as formulas are escaped.
- Reports and the history database are written with 0600 permissions.
- ASN lookups send resolved IPs to Team Cymru's DNS service.
- Passive sources are third-party services: each one learns which domain
  you looked up. Turn sources off on the start screen or with `--sources`.

## Development

```sh
go test -race ./...        # add -short to skip the scale tests
go vet ./...
go test ./internal/report -update   # after an intended report format change
```

Tests do not need network access: DNS runs against an in-process server,
probing against local HTTP and TLS servers, and sources against recorded
responses.

Planned work is listed in [TODO.md](TODO.md).

## License

MIT, see [LICENSE](LICENSE). The built-in wordlist comes from
[SecLists](https://github.com/danielmiessler/SecLists) (MIT), see
`internal/active/words.LICENSE`.
