# @dodgy-cloud/dnsrecon

A [swamp](https://swamp.club) behavior that runs
[dnsrecon](https://github.com/darkoperator/dnsrecon) and keeps what it finds as
swamp data, so you can see what changed between scans of the same target.

- **`enumerate`** runs one or more dnsrecon enumeration types against a domain:
  `std` by default (SOA, NS, A, AAAA, MX, TXT, SRV), plus `axfr`, `srv`, `caa`,
  `crt`, `brt`, `zonewalk`, `bing`, `yand` and `tld`.
- **`reverse`** looks up the PTR record of every address in an IP range
  (`-t rvl`).
- **Records are normalized and deduplicated.** Names are lowercased with the
  trailing dot removed. A record is identified by what is in DNS, not by the
  addresses dnsrecon resolves for it, so a mail provider answering with
  different IPs is not a change.
- **Each scan is compared with the previous one** of the same target, when both
  looked for the same things the same way. Removals are counted carefully: see
  [When records count as removed](#when-records-count-as-removed).
- **Name server checks become findings:** zone transfer allowed (high),
  recursion advertised (medium), BIND version disclosed (low).

The behavior only runs dnsrecon. It doesn't bundle or install it.

## Installing dnsrecon

Use dnsrecon 1.7 or later. The `dnsrecon` package on PyPI is an old 0.10 release
that doesn't run on current Python, so install from upstream:

```sh
python3 -m venv ~/.local/share/dnsrecon
~/.local/share/dnsrecon/bin/pip install git+https://github.com/darkoperator/dnsrecon.git
```

The Arch AUR package `python-dnsrecon` is 1.6.3 at the time of writing. It
works, except that its `-n` accepts only IP addresses and `https://` name
servers; the behavior refuses to run 1.6 with other `nameServers` rather than
let dnsrecon crash.

If dnsrecon isn't on `PATH`, set `dnsreconPath`. If that is a wrapper script, it
must `exec` dnsrecon, or the timeout can't stop it.

## Usage

```sh
swamp extension pull @dodgy-cloud/dnsrecon
swamp behavior create @dodgy-cloud/dnsrecon dnsrecon

swamp behavior run dnsrecon enumerate --input domain=example.com
swamp behavior run dnsrecon enumerate --input domain=example.com \
  --input 'types=["std","axfr","crt"]'
swamp behavior run dnsrecon reverse --input range=192.0.2.0/24
```

### Global arguments

| Argument               | Default              | Notes                                                                                     |
| ---------------------- | -------------------- | ----------------------------------------------------------------------------------------- |
| `dnsreconPath`         | `dnsrecon` on `PATH` |                                                                                           |
| `nameServers`          | the target's SOA     | `-n`. IPs, hostnames, `https://` DoH, `tls://` DoT, `quic://` DoQ (1.6: IPs and DoH only) |
| `lifetime`             | 3 (dnsrecon's)       | `--lifetime`, seconds per DNS answer                                                      |
| `threads`              | 32 (dnsrecon's)      | `--threads`                                                                               |
| `tcp`                  | false                | `--tcp`                                                                                   |
| `skipNameServerChecks` | false                | `--disable_check_recursion --disable_check_bindversion`                                   |
| `timeoutSeconds`       | 900                  | dnsrecon is killed after this long and the run fails                                      |
| `removeAfterMisses`    | 2                    | Complete scans in a row a record must be missing from to count as removed                 |

### `enumerate` arguments

| Argument             | Default  | Notes                                                                                    |
| -------------------- | -------- | ---------------------------------------------------------------------------------------- |
| `domain`             | —        | Required. A DNS name; anything else (including `-…`) is rejected.                        |
| `types`              | `[std]`  | Run together in one dnsrecon call (`-t axfr,std,…`).                                     |
| `dictionary`         | built in | Word list for `brt` (`-D`), absolute or relative to the repo root. Used only with `brt`. |
| `filterWildcard`     | true     | With `brt`, drop names that only hit the wildcard address (`-f`).                        |
| `continueOnWildcard` | false    | With `brt`, brute force a domain that has a wildcard record (`--iw`). See below.         |

dnsrecon asks whether to go on when `brt` meets a wildcard domain. The behavior
answers no, so without `continueOnWildcard` brute forcing is skipped for that
domain, the other types still run, and the scan lists "Domain bruteforcing
aborted." in `warnings`. The skip happens on every scan of that domain, so it
doesn't make the scan incomplete.

### `reverse` arguments

| Argument     | Default | Notes                                                                                           |
| ------------ | ------- | ----------------------------------------------------------------------------------------------- |
| `range`      | —       | Required. CIDR (`192.0.2.0/24`) or first-last (`192.0.2.1-192.0.2.50`).                         |
| `allowLarge` | false   | Ranges are capped at 65,536 addresses (an IPv4 /16, an IPv6 /112); this raises it to 1,048,576. |

Large sweeps are slow: an address that doesn't answer costs `lifetime` seconds,
spread over `threads`. dnsrecon writes its results only when it finishes, so a
sweep stopped by `timeoutSeconds` saves nothing. Raise both for big ranges.

## Output in swamp

A domain's data is named after it (`records-example.com`). A range's is prefixed
`rvl+`, with `/` written as `+` and `:` as `_` (`records-rvl+192.0.2.0+24`), so
a range and a domain never share a name. IPv6 ranges are written out in full
first (`2001:db8::/112` becomes `rvl+2001_db8_0_0_0_0_0_0+112`), so one range
has one history however it is typed.

| Data               | Kind     | Contents                                                                                                                                                |
| ------------------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `records-<target>` | resource | `target`, `kind`, `types`, `profile`, `scannedAt`, `count`, `staleCount`, `records[]`                                                                   |
| `scan-<target>`    | resource | dnsrecon version and command, timing, `countsByType`, `complete`, `errors[]`, `warnings[]`, `nameServers[]`, `zoneTransfers[]`, `findings[]`, `changes` |
| `raw-<target>`     | file     | dnsrecon's JSON output, with name server URLs redacted (see below)                                                                                      |
| `log-<target>`     | file     | dnsrecon's console output, kept 30 days. Also written when the run fails, since it explains the failure; nothing else is written then.                  |

Each record has:

- `key`: `type|name|value`, its identity for change tracking.
- `type`, `name`, `value`. The value is the address for A, AAAA and PTR; the
  target for CNAME and NS; the exchange for MX; `mname` for SOA; the text for
  TXT and SPF; `target:port` for SRV; the `flags tag "value"` text for CAA.
  Other types use all their fields except `type`, `name`, `domain`, `address`
  and `zone_server`.
- `addresses`: the record's own address (A, AAAA, PTR) or the addresses dnsrecon
  resolved for its target (MX, NS, SRV, CNAME, …). An MX exchange with an IPv4
  and an IPv6 address is one record.
- Type `NAME`: a name dnsrecon found (by zone walk, say) with no address; its
  value is empty.
- `domain`, `via` (`query`, or `axfr` if it was only seen in a zone transfer),
  `zoneServers`.
- `lastSeenAt`, `stale` and `missedScans` (see below).
- `data`: every other field dnsrecon reported.

Name server URLs can carry an account id in their user info, path or query
(`https://dns.example/abc123`). They are passed to dnsrecon as given, but
everything the behavior logs or stores shows them as scheme and host only
(`https://dns.example/…`): `scan.command`, `raw-<target>`, `log-<target>`, and
`profile.nameServers`, which adds a short hash of the full URL so that two
different URLs still compare as different.

```sh
swamp data query 'behavior("dnsrecon") && name == "scan-example.com"' --select content
```

### When records count as removed

`changes` compares this scan with the last `records-<target>`:

- `comparedWith` is null, with a `note`, on the first scan of a target, and when
  the `profile` differs: the types, name servers, TCP, or with `brt` the word
  list (by content hash) and wildcard options. Each of those changes what a scan
  can find.
- `added` lists records the previous records didn't have.
- A record missing from a **complete** scan goes to `pendingRemoval` and stays
  in `records-<target>` marked `stale`. Only when it has been missing from
  `removeAfterMisses` complete scans (2 by default) does it go to `removed` and
  leave. Incomplete scans in between neither count nor reset the tally; a scan
  that returns the record does. dnsrecon turns DNS timeouts into empty answers
  without reporting them, so one miss isn't proof.
- A scan is **incomplete** (`complete: false`) when dnsrecon logged errors:
  timeouts it did report, failed lookups, a zone transfer that broke off, or an
  external source such as crt.sh failing after its retries. They are in
  `errors`. Records missing from an incomplete scan go to `notRechecked`, are
  kept as `stale`, and don't count toward removal. Empty answers (no SRV, no
  MX), refused zone transfers, crt.sh attempts that a retry recovered and the
  wildcard brute-force skip aren't errors.
- **A target whose scans are always incomplete never has removals**: a domain
  that no longer exists, or a lookup that fails every time. Its stale records
  pile up. Watch `complete` and `errors` on `scan-<target>`.
- A record seen only through a zone transfer is also `notRechecked` when no zone
  transfer succeeded this time. A name server that stopped allowing AXFR, or
  rate-limited you, doesn't mean the record left the zone. Such records are kept
  for as long as transfers keep failing.
- A stale record that comes back is not `added`; it is just no longer stale.

## Things to know

- **These are live queries.** `std` sends ordinary DNS queries to the target's
  name servers. `axfr` asks each name server for the whole zone. `brt` sends one
  query per dictionary word. `bing`, `yand` and `crt` query third-party
  services, and `tld` downloads the Public Suffix List from GitHub before trying
  the name under every TLD. Only scan domains and ranges you're allowed to.
- **The recursion finding is a hint.** dnsrecon only checks whether the name
  server sets the recursion-available (RA) flag for the machine running the
  scan, not whether it actually answered. A scan from inside a network will flag
  internal resolvers.
- **Zone transfer records often have no owner name.** dnsrecon reports TXT,
  HINFO, RP, AFSDB, LOC, NAPTR, CERT and DNSKEY records from a zone transfer
  without one, so they are stored under the domain, and two such records with
  the same content at different names are one record. dnsrecon also joins the
  strings of a multi-string TXT record with a semicolon and a space in a zone
  transfer and with nothing in a query, so the same long TXT record (a DKIM key,
  say) can appear twice, once per `via`.
- **dnsrecon exits 0 for a domain that doesn't exist.** The scan logs an error
  and is incomplete.
- **Zone transfers are flaky against public test servers.** They often
  rate-limit TCP port 53. A failed transfer shows as `success: false` in
  `zoneTransfers`, with dnsrecon's `reason` when it gave one.
- **dnsrecon keeps its own log** in `~/.config/dnsrecon/dnsrecon.log` (rotated
  at 100 MB), with every scan's full output, name server URLs unredacted. The
  behavior leaves it alone: redirecting HOME would break dnsrecon installed with
  `pip --user` or through pyenv and similar shims.

## Development

Unit tests use a fake `dnsrecon` shell script, so they don't touch the network:

```sh
deno test --allow-read --allow-write --allow-run extensions/behaviors/
```

## License

MIT — see [LICENSE](LICENSE).
