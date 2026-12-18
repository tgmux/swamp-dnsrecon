# @dodgy-cloud/dnsrecon

A [swamp](https://swamp.club) behavior that runs
[dnsrecon](https://github.com/darkoperator/dnsrecon) and keeps what it finds as swamp data, so you
can see what changed between scans of the same target.

- **`enumerate`** runs one or more dnsrecon enumeration types against a domain: `std` by default
  (SOA, NS, A, AAAA, MX, TXT, SRV), plus `axfr`, `srv`, `caa`, `crt`, `brt`, `zonewalk`, `bing`,
  `yand` and `tld`.
- **`reverse`** looks up the PTR record of every address in an IP range (`-t rvl`).
- **Records are normalized and deduplicated.** Names are lowercased with the trailing dot removed. A
  record that several name servers handed over in zone transfers is stored once, with the list of
  those servers.
- **Each scan is compared with the previous one** of the same target, but only when it ran the same
  enumeration types.
- **Name server checks become findings:** zone transfer allowed (high), recursion open to anyone
  (medium), BIND version disclosed (low).

The behavior only runs dnsrecon. It doesn't bundle or install it.

## Installing dnsrecon

Use dnsrecon 1.6 or later. The `dnsrecon` package on PyPI is an old 0.10 release that doesn't run on
current Python. Install it another way:

```sh
# Arch (AUR)
paru -S python-dnsrecon

# anywhere, from upstream
python3 -m venv ~/.local/share/dnsrecon
~/.local/share/dnsrecon/bin/pip install git+https://github.com/darkoperator/dnsrecon.git
```

If dnsrecon isn't on `PATH`, set `dnsreconPath`.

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

| Argument               | Default              | dnsrecon flag                                                                    |
| ---------------------- | -------------------- | -------------------------------------------------------------------------------- |
| `dnsreconPath`         | `dnsrecon` on `PATH` |                                                                                  |
| `nameServers`          | the target's SOA     | `-n` (IPs, hostnames, `https://` DoH, `tls://` DoT, `quic://` DoQ)               |
| `lifetime`             | 3 (dnsrecon's)       | `--lifetime`, seconds per DNS answer                                             |
| `threads`              | 32 (dnsrecon's)      | `--threads`                                                                      |
| `tcp`                  | false                | `--tcp`                                                                          |
| `skipNameServerChecks` | false                | `--disable_check_nxdomain --disable_check_recursion --disable_check_bindversion` |
| `timeoutSeconds`       | 900                  | dnsrecon is killed after this long and the run fails                             |

### `enumerate` arguments

| Argument             | Default  | Notes                                                                  |
| -------------------- | -------- | ---------------------------------------------------------------------- |
| `domain`             | —        | Required. A DNS name; anything else (including `-…`) is rejected.      |
| `types`              | `[std]`  | Run together in one dnsrecon call (`-t std,axfr,…`).                   |
| `dictionary`         | built in | Word list for `brt` (`-D`), absolute or relative to the repo root.     |
| `filterWildcard`     | true     | With `brt`, drop names that only hit the wildcard address (`-f`).      |
| `continueOnWildcard` | false    | With `brt`, keep going when the domain has a wildcard record (`--iw`). |

### `reverse` arguments

| Argument | Notes                                                                   |
| -------- | ----------------------------------------------------------------------- |
| `range`  | Required. CIDR (`192.0.2.0/24`) or first-last (`192.0.2.1-192.0.2.50`). |

## Output in swamp

Data names use the target with anything other than `a-z 0-9 . -` replaced by `-` (so `192.0.2.0/24`
becomes `192.0.2.0-24`).

| Data               | Kind     | Contents                                                                                                          |
| ------------------ | -------- | ----------------------------------------------------------------------------------------------------------------- |
| `records-<target>` | resource | `target`, `kind`, `types`, `scannedAt`, `count`, `records[]`                                                      |
| `scan-<target>`    | resource | dnsrecon version and command, timing, `countsByType`, `nameServers[]`, `zoneTransfers[]`, `findings[]`, `changes` |
| `raw-<target>`     | file     | dnsrecon's JSON output, unchanged                                                                                 |
| `log-<target>`     | file     | dnsrecon's console output (kept 30 days)                                                                          |

Each record has `key`, `type`, `name`, `value`, `address`, `domain`, `via` (`query`, or `axfr` if it
was only seen in a zone transfer), `zoneServers` and `data` (every other field dnsrecon reported).
The `value` is the field that identifies the record for its type: the address for A, AAAA and PTR;
the target for CNAME and NS; the exchange for MX; `mname` for SOA; the text for TXT and SPF;
`target:port` for SRV. Other types use all their fields.

`key` is `type|name|value|address`, with the address left out when it is already the value. An MX
exchange with an IPv4 and an IPv6 address is two records.

```sh
swamp data query 'behavior("dnsrecon") && name == "scan-example.com"' --select content
```

### When records count as removed

`changes` compares this scan with the last `records-<target>`:

- `comparedWith` is null, with a `note`, on the first scan of a target and when the last scan ran
  different types.
- `added` and `removed` list record keys.
- A record last seen only through a zone transfer is not counted as removed when no zone transfer
  succeeded this time. It goes in `notRechecked` instead, because a name server that stopped
  allowing AXFR (or rate-limited you) doesn't mean the record left the zone.

## Things to know

- **These are live queries.** `std` sends ordinary DNS queries to the target's name servers. `axfr`
  asks each name server for the whole zone. `brt` sends one query per dictionary word. `bing`,
  `yand` and `crt` query third-party services. Only scan domains and ranges you're allowed to.
- **dnsrecon exits 0 for a domain that doesn't exist.** The run succeeds with no records.
- **Zone transfers are flaky against public test servers.** They often rate-limit TCP port 53. A
  failed transfer shows as `success: false` in `zoneTransfers`.

## Development

Unit tests use a fake `dnsrecon` shell script, so they don't touch the network:

```sh
deno test --allow-read --allow-write --allow-run extensions/behaviors/
```

## License

MIT — see [LICENSE](LICENSE).
