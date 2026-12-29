# TODO

## Discovery

- [ ] More passive sources, with optional API keys: VirusTotal,
      SecurityTrails, Chaos, web archives.
- [ ] Fall back to the crt.sh Postgres interface when its web API fails.
- [ ] Walk NSEC3 chains and crack the hashes offline with the wordlist.
- [ ] Reverse DNS sweeps of netblocks the target owns (needs reliable
      ownership detection first).
- [ ] Resolver pool: fetch public resolver lists, health check them, drop
      ones that return bad answers.
- [ ] Learn permutation patterns from found names instead of fixed rules.
- [ ] Back off automatically when timeouts or SERVFAIL rates climb.
- [ ] Use empty nodes found by permutations as recursion seeds, not only
      those found by root brute force.
- [ ] Fetch scripts linked from pages and mine them for names.
- [ ] Stop re-checking names that have been dead for many scans.

## Probing

- [ ] Favicon hash (mmh3, Shodan compatible).
- [ ] Offline ASN database (iptoasn), so resolved IPs are not sent to Team
      Cymru.

## TUI

- [ ] Save settings between runs (`~/.config/dnsrex/config.toml`).
- [ ] Edit flag-only settings in the TUI: resolvers, DNS rate, probe
      limits, timeouts.
- [ ] Open any saved scan, not only the newest one per domain.
- [ ] Compare any two saved scans.
- [ ] Keep the log with saved scans.

## History

- [ ] Diff apex records and zone results: MX, NS, TXT, SPF, DMARC, CAA,
      AXFR, DNSSEC.
- [ ] Export changes as JSON or CSV, and notify (desktop or webhook).
- [ ] Document scheduled scans with a systemd timer.
- [ ] Delete a domain's history from the TUI; configurable retention.

## Not planned

- Virtual host fuzzing and port scanning.
