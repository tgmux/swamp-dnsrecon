/**
 * Runs dnsrecon (https://github.com/darkoperator/dnsrecon) and keeps what it
 * finds as swamp data, so each scan can be compared with the last complete scan
 * of the same target with the same settings.
 *
 * - `enumerate` runs one or more enumeration types (std, axfr, srv, crt, brt, …)
 *   against a domain.
 * - `reverse` runs a PTR sweep (`-t rvl`) over an IP range.
 *
 * Each run writes, per target:
 * - `records-<target>`: every record found, normalized and deduplicated, plus
 *   records from earlier scans that are missing now but not yet counted as
 *   removed;
 * - `scan-<target>`: counts, name server checks, findings (open zone transfer,
 *   recursion, BIND version disclosure), dnsrecon's errors, and what changed
 *   since the baseline;
 * - `baseline-<target>-<settings>`: the last complete scan of the target with
 *   the same settings (types, name servers, …), or with `compareWithIncomplete`
 *   the last scan, which the next such scan is compared with, so scans of
 *   different types don't disturb each other;
 * - dnsrecon's raw JSON and its log as files.
 *
 * dnsrecon is not bundled: install it and point `dnsreconPath` at it if it is
 * not on PATH.
 *
 * @module
 */
import { z } from "npm:zod@4";
import { isAbsolute, join, resolve } from "jsr:@std/path@1.1.2";

// ---------------------------------------------------------------- addresses

/** Parse a dotted-quad IPv4 address, or null. */
export function parseIPv4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p) || Number(p) > 255) return null;
    n = (n << 8n) | BigInt(Number(p));
  }
  return n;
}

/** Parse an IPv6 address (hex groups, optional `::`), or null. */
export function parseIPv6(text: string): bigint | null {
  if (!/^[0-9a-f:]+$/i.test(text) || text.split("::").length > 2) return null;
  const compressed = text.includes("::");
  const [head, rest] = compressed ? text.split("::") : [text, ""];
  const groups = (s: string) => (s === "" ? [] : s.split(":"));
  const h = groups(head);
  const t = groups(rest);
  const missing = 8 - h.length - t.length;
  if (compressed ? missing < 1 : missing !== 0) return null;
  let n = 0n;
  for (const g of [...h, ...Array(compressed ? missing : 0).fill("0"), ...t]) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}

const parseIP = (text: string): { family: 4 | 6; value: bigint } | null => {
  const v4 = parseIPv4(text);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = parseIPv6(text);
  return v6 === null ? null : { family: 6, value: v6 };
};

/** Addresses `reverse` sweeps without `allowLarge` (an IPv4 /16 or an IPv6 /112). */
export const RANGE_LIMIT = 65_536n;
/** Addresses `reverse` sweeps at most, even with `allowLarge` (an IPv4 /12). */
export const RANGE_HARD_LIMIT = 1_048_576n;

const formatIP = (ip: { family: 4 | 6; value: bigint }): string =>
  ip.family === 4
    ? [24n, 16n, 8n, 0n].map((sh) => String((ip.value >> sh) & 255n)).join(".")
    : [...Array(8).keys()].map((i) =>
      ((ip.value >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)
    )
      .join(":");

/** A range written one way only (IPv6 in full, without leading zeros), so one range has one history. */
export function canonicalRange(range: string): string {
  rangeSize(range);
  const cidr = range.match(/^([^/]+)\/(\d{1,3})$/);
  if (cidr) return `${formatIP(parseIP(cidr[1])!)}/${Number(cidr[2])}`;
  return range.split("-").map((a) => formatIP(parseIP(a)!)).join("-");
}

/** Count the addresses in a CIDR or first-last range; throws on anything else. */
export function rangeSize(range: string): bigint {
  const cidr = range.match(/^([^/]+)\/(\d{1,3})$/);
  if (cidr) {
    const ip = parseIP(cidr[1]);
    const bits = ip?.family === 4 ? 32 : 128;
    const prefix = Number(cidr[2]);
    if (!ip || prefix > bits) throw new Error(`not a valid CIDR: ${range}`);
    return 1n << BigInt(bits - prefix);
  }
  const span = range.split("-");
  if (span.length === 2) {
    const [a, b] = span.map(parseIP);
    if (!a || !b || a.family !== b.family) {
      throw new Error(`not a valid first-last range: ${range}`);
    }
    if (b.value < a.value) {
      throw new Error(`range ends before it starts: ${range}`);
    }
    return b.value - a.value + 1n;
  }
  throw new Error(
    `not a range: ${range} (use a CIDR such as 192.0.2.0/24 or first-last such as 192.0.2.1-192.0.2.50)`,
  );
}

// ---------------------------------------------------------------- arguments

const DOMAIN_RE =
  /^(?=.{1,253}\.?$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/i;

/** dnsrecon enumeration types `enumerate` accepts (`-t`). */
export const ENUM_TYPES = [
  "std",
  "axfr",
  "srv",
  "caa",
  "crt",
  "brt",
  "zonewalk",
  "bing",
  "yand",
  "tld",
] as const;

/** Settings shared by every run of a definition. */
export const GlobalArgsSchema = z.object({
  dnsreconPath: z.string().min(1).optional().describe(
    "dnsrecon executable. Default: dnsrecon on PATH. A wrapper script must exec dnsrecon, or the timeout cannot stop it.",
  ),
  nameServers: z.array(z.string().min(1)).optional().describe(
    "Name servers to query (-n). Default: the target's SOA. dnsrecon 1.7 accepts IPs, hostnames, https:// (DoH), tls:// and quic:// endpoints; 1.6 only IPs and https://.",
  ),
  lifetime: z.number().positive().optional().describe(
    "Seconds to wait for each DNS answer (--lifetime). dnsrecon's default is 3.",
  ),
  threads: z.number().int().min(1).max(256).optional().describe(
    "Concurrent lookups for brute force, reverse and SRV enumeration (--threads). dnsrecon's default is 32.",
  ),
  tcp: z.boolean().optional().describe(
    "Query over TCP (--tcp). Default false.",
  ),
  skipNameServerChecks: z.boolean().optional().describe(
    "Skip the recursion and BIND version checks on the name servers. Default false (checks run and appear as findings).",
  ),
  timeoutSeconds: z.number().int().min(10).optional().describe(
    "Kill dnsrecon after this many seconds and fail the run. Default 900.",
  ),
  removeAfterMisses: z.number().int().min(1).optional().describe(
    "Count a record as removed once this many complete scans in a row have not returned it. Default 2: dnsrecon turns DNS timeouts into empty answers without saying so, so one miss is not proof.",
  ),
  compareWithIncomplete: z.boolean().optional().describe(
    "Let a scan in which dnsrecon logged errors become the baseline the next scan is compared with. Default false: only complete scans become baselines, so a failed lookup or a failed external source (crt.sh) never makes the next scan report everything as added.",
  ),
});
/** Parsed global arguments. */
export type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

/** Arguments of the `enumerate` method. */
export const EnumerateArgsSchema = z.object({
  domain: z.string().regex(DOMAIN_RE, "must be a DNS name such as example.com")
    .describe("Domain to enumerate."),
  types: z.array(z.enum(ENUM_TYPES)).min(1).optional().describe(
    "Enumeration types (-t), run together in one dnsrecon call. Default [std]. std = SOA, NS, A, AAAA, MX, TXT, SRV; axfr = try a zone transfer from every name server; crt = crt.sh certificate transparency; brt = brute-force names from `dictionary`.",
  ),
  dictionary: z.string().min(1).optional().describe(
    "Word list for brt (-D), absolute or relative to the repository root. Default: dnsrecon's built-in list.",
  ),
  filterWildcard: z.boolean().optional().describe(
    "With brt, drop names that only resolve to the wildcard address (-f). Default true.",
  ),
  continueOnWildcard: z.boolean().optional().describe(
    "With brt, brute force a domain that has a wildcard record (--iw). Default false: brt is skipped for such a domain and the scan lists that in `errors`.",
  ),
});
/** Parsed `enumerate` arguments. */
export type EnumerateArgs = z.infer<typeof EnumerateArgsSchema>;

const isRange = (r: string) => {
  try {
    rangeSize(r);
    return true;
  } catch {
    return false;
  }
};

/** Arguments of the `reverse` method. */
export const ReverseArgsSchema = z.object({
  range: z.string().min(1).refine(
    isRange,
    "must be a CIDR (192.0.2.0/24) or first-last range (192.0.2.1-192.0.2.50)",
  ).describe(
    "IP range to sweep for PTR records: CIDR (192.0.2.0/24) or first-last (192.0.2.1-192.0.2.50).",
  ),
  allowLarge: z.boolean().optional().describe(
    "Allow more than 65,536 addresses (up to 1,048,576). Raise timeoutSeconds and threads to match: dnsrecon saves nothing from a sweep that times out. Default false.",
  ),
});
/** Parsed `reverse` arguments. */
export type ReverseArgs = z.infer<typeof ReverseArgsSchema>;

// ---------------------------------------------------------------- schemas

const RecordSchema = z.object({
  key: z.string().describe(
    "type|name|value: stable identity used for change tracking",
  ),
  type: z.string(),
  name: z.string().describe(
    "Owner name. Zone-transfer records that dnsrecon reports without one (TXT, HINFO, RP, LOC, …) get the scanned domain.",
  ),
  value: z.string(),
  addresses: z.array(z.string()).describe(
    "The record's own address (A, AAAA, PTR), or the addresses dnsrecon resolved for its target (MX, NS, SRV, …). The latter are not part of the identity: they can change between scans.",
  ),
  domain: z.string().nullable(),
  via: z.enum(["query", "axfr"]).describe(
    "axfr if the record was only seen in a zone transfer",
  ),
  zoneServers: z.array(z.string()).describe(
    "Name servers that handed this record over in a zone transfer",
  ),
  lastSeenAt: z.string().describe("When a scan last returned this record"),
  stale: z.boolean().describe(
    "true if the latest scan did not return this record; it is kept until it counts as removed",
  ),
  missedScans: z.number().describe(
    "Complete scans in a row that did not return this record",
  ),
  data: z.record(z.string(), z.unknown()).describe(
    "Every other field dnsrecon reported",
  ),
});
/** One normalized DNS record, as stored in `records-<target>`. */
export type DnsRecord = z.infer<typeof RecordSchema>;

const ProfileSchema = z.object({
  kind: z.enum(["domain", "range"]),
  types: z.array(z.string()),
  nameServers: z.array(z.string()).describe(
    "Name servers, URLs redacted with a short hash of the full value appended",
  ),
  dictionary: z.string().nullable().describe(
    "sha256 of the brt word list, when brt ran with one",
  ),
  filterWildcard: z.boolean().nullable(),
  continueOnWildcard: z.boolean().nullable(),
  tcp: z.boolean(),
}).describe(
  "What decides which records a scan can find. Scans are compared only when this matches.",
);
/** What a scan looked for and how. */
export type Profile = z.infer<typeof ProfileSchema>;

const RecordsSchema = z.object({
  target: z.string(),
  kind: z.enum(["domain", "range"]),
  types: z.array(z.string()),
  profile: ProfileSchema,
  scannedAt: z.string(),
  complete: z.boolean().optional().describe(
    "false if dnsrecon logged errors in this scan. Absent in records written before version 2026.12.18.2.",
  ),
  count: z.number().describe("Records this scan returned"),
  staleCount: z.number().describe(
    "Records kept from earlier scans that this scan did not return",
  ),
  records: z.array(RecordSchema),
});
/** The `records-<target>` resource. */
export type RecordsData = z.infer<typeof RecordsSchema>;

const FindingSchema = z.object({
  severity: z.enum(["high", "medium", "low", "info"]),
  check: z.string(),
  nameServer: z.string().nullable(),
  detail: z.string(),
});
type Finding = z.infer<typeof FindingSchema>;

const ScanSchema = z.object({
  target: z.string(),
  kind: z.enum(["domain", "range"]),
  types: z.array(z.string()),
  dnsreconVersion: z.string().nullable(),
  command: z.array(z.string()).describe(
    "dnsrecon's arguments; URL paths of name servers are redacted",
  ),
  startedAt: z.string(),
  finishedAt: z.string(),
  durationSeconds: z.number(),
  recordCount: z.number(),
  countsByType: z.record(z.string(), z.number()),
  complete: z.boolean().describe(
    "false if dnsrecon logged errors (failed lookups, failed external sources, skipped brute force): its results may be partial",
  ),
  errors: z.array(z.string()).describe(
    "Error lines dnsrecon logged, other than failed zone transfers and empty answers",
  ),
  warnings: z.array(z.string()).describe(
    "Deliberate skips dnsrecon logged (brute force skipped for a wildcard domain); they don't make the scan incomplete",
  ),
  nameServers: z.array(z.object({
    name: z.string(),
    address: z.string().nullable(),
    recursive: z.boolean().nullable().describe(
      "null if the check was skipped",
    ),
    version: z.string().nullable(),
  })),
  zoneTransfers: z.array(
    z.object({
      nameServer: z.string(),
      success: z.boolean(),
      method: z.string().nullable(),
      reason: z.string().nullable(),
    }),
  ),
  findings: z.array(FindingSchema),
  changes: z.object({
    baseline: z.string().optional().describe(
      "Data name of the baseline for this target and these settings. Absent in scans written before version 2026.12.18.2.",
    ),
    baselineUpdated: z.boolean().optional().describe(
      "Whether this scan became the baseline. false for an incomplete scan unless compareWithIncomplete is set. Absent in scans written before version 2026.12.18.2.",
    ),
    comparedWith: z.string().nullable().describe(
      "scannedAt of the baseline compared against",
    ),
    note: z.string().nullable(),
    added: z.array(z.string()),
    removed: z.array(z.string()).describe(
      "Records missing from `removeAfterMisses` complete scans in a row",
    ),
    pendingRemoval: z.array(z.string()).describe(
      "Records missing from this complete scan, not yet missing long enough to count as removed",
    ),
    notRechecked: z.array(z.string()).describe(
      "Records missing from a scan that could not have confirmed them gone (zone transfer failed, or dnsrecon logged errors)",
    ),
  }),
});
/** The `scan-<target>` resource. */
export type ScanData = z.infer<typeof ScanSchema>;

// ---------------------------------------------------------------- parsing

type Raw = Record<string, unknown>;

const s = (v: unknown): string | null =>
  v === undefined || v === null || v === "" ? null : String(v);
const host = (v: unknown): string | null =>
  s(v)?.toLowerCase().replace(/\.$/, "") ?? null;

/** The raw field holding a record type's value. Types not listed are keyed by all their other fields. */
const VALUE_OF: Record<string, (r: Raw) => string | null> = {
  NAME: () => "",
  A: (r) => s(r.address),
  AAAA: (r) => s(r.address),
  PTR: (r) => s(r.address),
  // `caa` reports the CNAME chain with the owner in `target` and the alias in `address`.
  CNAME: (r) =>
    host(r.target) === host(r.name) ? host(r.address) : host(r.target),
  NS: (r) => host(r.target),
  SOA: (r) => host(r.mname),
  MX: (r) => host(r.exchange),
  TXT: (r) => s(r.strings) ?? s(r.txt),
  SPF: (r) => s(r.strings) ?? s(r.txt),
  SRV: (r) => `${host(r.target) ?? ""}:${s(r.port) ?? ""}`,
  CAA: (r) => s(r.address),
};
/** Types whose address is the record itself; for the rest it is a lookup dnsrecon made. */
const ADDRESS_IS_VALUE = new Set(["A", "AAAA", "PTR", "CAA"]);
const COMMON = new Set(["type", "name", "domain", "address", "zone_server"]);

/** A zone transfer attempt as dnsrecon reported it. */
export interface ZoneTransfer {
  nameServer: string;
  success: boolean;
  method: string | null;
  reason: string | null;
}

/**
 * Turn dnsrecon's JSON into deduplicated records plus its non-record entries.
 * `scannedDomain` stands in for records that carry no domain (dnsrecon 1.6).
 */
export function parseOutput(
  raw: unknown,
  scannedAt: string,
  scannedDomain: string | null = null,
): { records: DnsRecord[]; zoneTransfers: ZoneTransfer[]; nsRaw: Raw[] } {
  if (!Array.isArray(raw)) {
    throw new Error("dnsrecon JSON output is not an array");
  }
  const byKey = new Map<string, DnsRecord>();
  const zoneTransfers = new Map<string, ZoneTransfer>();
  const nsRaw: Raw[] = [];
  for (let r of raw as Raw[]) {
    if (!r || typeof r !== "object") continue;
    let type = s(r.type)?.toUpperCase();
    if (!type || type === "SCANINFO") continue;
    if (r.address === "no_ip") {
      // zonewalk and zone transfers use "no_ip" for a name with no address.
      r = { ...r };
      delete r.address;
      if (type === "A" || type === "AAAA") type = "NAME";
    }
    if (type === "INFO") {
      const ns = s(r.ns_server);
      if (ns && r.zone_transfer !== undefined) {
        // dnsrecon reports success, then failure if reading the zone broke off: the last report wins.
        const prev = zoneTransfers.get(ns);
        zoneTransfers.set(ns, {
          nameServer: ns,
          success: r.zone_transfer === "success",
          method: s(r.method) ?? prev?.method ?? null,
          reason: s(r.reason),
        });
      }
      continue;
    }
    const domain = host(r.domain) ?? scannedDomain;
    const name = host(r.name) ?? domain ?? "";
    const address = s(r.address);
    const rest: Raw = {};
    for (const [k, v] of Object.entries(r)) if (!COMMON.has(k)) rest[k] = v;
    const value = VALUE_OF[type]?.(r) ??
      Object.keys(rest).sort().map((k) => `${k}=${JSON.stringify(rest[k])}`)
        .join(" ");
    const key = [type, name, value].join("|");
    const zoneServer = s(r.zone_server);
    if (type === "NS" && !zoneServer) nsRaw.push(r);
    const own = ADDRESS_IS_VALUE.has(type);
    const resolved = address && !own && address !== value ? address : null;

    const seen = byKey.get(key);
    if (seen) {
      if (zoneServer && !seen.zoneServers.includes(zoneServer)) {
        seen.zoneServers.push(zoneServer);
      }
      if (resolved && !seen.addresses.includes(resolved)) {
        seen.addresses.push(resolved);
      }
      if (!zoneServer) seen.via = "query";
      seen.data = { ...rest, ...seen.data };
      continue;
    }
    byKey.set(key, {
      key,
      type,
      name,
      value,
      addresses: own && type !== "CAA" && address
        ? [address]
        : resolved
        ? [resolved]
        : [],
      domain,
      via: zoneServer ? "axfr" : "query",
      zoneServers: zoneServer ? [zoneServer] : [],
      lastSeenAt: scannedAt,
      stale: false,
      missedScans: 0,
      data: rest,
    });
  }
  const records = [...byKey.values()].sort(byIdentity);
  for (const r of records) {
    r.zoneServers.sort();
    r.addresses.sort();
  }
  return {
    records,
    zoneTransfers: [...zoneTransfers.values()].sort((a, b) =>
      a.nameServer.localeCompare(b.nameServer)
    ),
    nsRaw,
  };
}

const byIdentity = (a: DnsRecord, b: DnsRecord) =>
  a.type.localeCompare(b.type) || a.name.localeCompare(b.name) ||
  a.value.localeCompare(b.value);

/**
 * dnsrecon ERROR lines that are not failures: failed zone transfers (reported
 * in `zoneTransfers`), answers that are simply empty, and the recursion check
 * (reported as a finding).
 */
const NOT_A_FAILURE = [
  /^Zone Transfer Failed for /,
  /^Port 53 TCP is being filtered/,
  /^\S+ failed against /,
  /^\S+ from \S+ exceeded /,
  /^\w+: No records were returned\.?$/,
  /^No SRV Records Found for /,
  /^Could not Resolve (MX|NS) Records for /,
  /^No answer for DNSSEC query for /,
  /^No NSEC3 records were returned for /,
  /^Certificates for subdomains not found/,
  /^Recursion enabled on NS Server /,
  // crt.sh is retried; a final failure is logged as "crt: external source request failed".
  /^Connection with crt\.sh failed/,
  /^Bad http status from crt\.sh/,
];

/** ERROR lines that report a deliberate, repeatable skip: listed as warnings, not failures. */
const SKIP = [/^Domain bruteforcing aborted/];

/**
 * Sort the ERROR lines of dnsrecon's console log (`<time> ERROR <message>`)
 * into `errors` (results may be partial) and `warnings` (a deliberate skip).
 * A message dnsrecon split over several ERROR lines is joined back together.
 */
export function logErrors(
  log: string,
): { errors: string[]; warnings: string[] } {
  const messages: string[] = [];
  let previousWasError = false;
  for (const line of log.split("\n")) {
    const m = line.match(/^\S+\s+ERROR\s+(.*\S)\s*$/);
    if (!m) {
      previousWasError = false;
      continue;
    }
    const msg = m[1].trim();
    const last = messages[messages.length - 1];
    const continues = previousWasError && last !== undefined &&
      /^[a-z]/.test(msg) && !/^[a-z]+: /.test(msg) && !/[.!?:)"]$/.test(last);
    if (continues) {
      messages[messages.length - 1] += ` ${msg}`;
    } else {
      messages.push(msg);
    }
    previousWasError = true;
  }
  const errors: string[] = [];
  const warnings: string[] = [];
  for (const msg of new Set(messages)) {
    if (SKIP.some((re) => re.test(msg))) warnings.push(msg);
    else if (!NOT_A_FAILURE.some((re) => re.test(msg))) errors.push(msg);
  }
  return { errors, warnings };
}

const truthy = (v: unknown): boolean | null => {
  const t = s(v)?.toLowerCase();
  return t === undefined || t === null ? null : t === "true";
};

/** Name server facts and the findings they imply. */
export function assess(
  nsRaw: Raw[],
  zoneTransfers: ZoneTransfer[],
  axfrRecords: number,
  checksRan: boolean,
): { nameServers: ScanData["nameServers"]; findings: Finding[] } {
  const byName = new Map<string, ScanData["nameServers"][number]>();
  for (const r of nsRaw) {
    const name = host(r.target) ?? "";
    const address = s(r.address);
    const k = `${name}|${address ?? ""}`;
    if (byName.has(k)) continue;
    byName.set(k, {
      name,
      address,
      recursive: checksRan ? truthy(r.recursive) : null,
      version: checksRan
        ? s(r.Version ?? r.version)?.replace(/^"|"$/g, "") ?? null
        : null,
    });
  }
  const nameServers = [...byName.values()].sort((a, b) =>
    a.name.localeCompare(b.name) ||
    (a.address ?? "").localeCompare(b.address ?? "")
  );
  const label = (ns: { name: string; address: string | null }) =>
    ns.address ? `${ns.name} (${ns.address})` : ns.name;

  const findings: Finding[] = [];
  for (const zt of zoneTransfers.filter((z) => z.success)) {
    findings.push({
      severity: "high",
      check: "zone-transfer",
      nameServer: zt.nameServer,
      detail: `${zt.nameServer} allows ${
        zt.method ?? "AXFR"
      }: anyone who can reach it can download the whole zone (${axfrRecords} records came from zone transfers this run)`,
    });
  }
  for (const ns of nameServers) {
    if (ns.recursive) {
      findings.push({
        severity: "medium",
        check: "recursion-advertised",
        nameServer: label(ns),
        detail: `${
          label(ns)
        } set the recursion-available (RA) flag for this scanner, so it may resolve any name for anyone who can reach it (cache snooping, amplification). dnsrecon checks only the flag, not that an answer came back.`,
      });
    }
    if (ns.version) {
      findings.push({
        severity: "low",
        check: "version-disclosure",
        nameServer: label(ns),
        detail: `${label(ns)} answers version.bind with "${ns.version}"`,
      });
    }
  }
  return { nameServers, findings };
}

/** Which profile fields differ, or an empty list. */
function profileDiff(a: Profile, b: Profile): string[] {
  return (Object.keys(b) as (keyof Profile)[]).filter((k) =>
    JSON.stringify(a[k]) !== JSON.stringify(b[k])
  );
}

type Changes = Omit<ScanData["changes"], "baseline" | "baselineUpdated">;

/** Short, stable id of a profile, used to name its baseline. */
export async function profileKey(p: Profile): Promise<string> {
  const canonical = JSON.stringify(
    (Object.keys(p) as (keyof Profile)[]).sort().map((k) => [k, p[k]]),
  );
  return (await sha256Text(canonical)).slice(0, 12);
}

/**
 * The target's latest records, if an older version wrote them: before baselines
 * existed, they were what the next scan was compared with. They have no
 * `complete` field; it is taken from the scan written with them (same
 * timestamp) and stays unset, meaning possibly incomplete, if that can't tell.
 * Their name servers are normalized as `profileNameServers` now does.
 */
export function legacyRecords(
  records: unknown,
  scan: unknown,
): { data: RecordsData | null; unreadable: boolean } {
  if (records == null) return { data: null, unreadable: false };
  const parsed = RecordsSchema.safeParse(records);
  if (!parsed.success) return { data: null, unreadable: true };
  if (parsed.data.complete !== undefined) {
    return { data: null, unreadable: false };
  }
  const data = {
    ...parsed.data,
    profile: {
      ...parsed.data.profile,
      nameServers: canonicalNameServers(parsed.data.profile.nameServers),
    },
  };
  const sc = (scan ?? {}) as { startedAt?: unknown; complete?: unknown };
  if (sc.startedAt === data.scannedAt && typeof sc.complete === "boolean") {
    data.complete = sc.complete;
  }
  return { data, unreadable: false };
}

/**
 * Choose what a scan is compared with: the stored baseline for its profile or,
 * when there is none, legacy records (see `legacyRecords`) scanned with the
 * same profile. One that is incomplete, or may be, is used only when
 * `compareWithIncomplete` is set.
 */
export function pickBaseline(
  stored: {
    baseline: unknown;
    legacy: ReturnType<typeof legacyRecords>;
  },
  profile: Profile,
  compareWithIncomplete: boolean,
): { previous: RecordsData | null; note: string | null } {
  const unreadable = {
    previous: null,
    note:
      "the stored records could not be read, so this counts as a first scan",
  };
  let candidate: RecordsData | null = null;
  if (stored.baseline != null) {
    const parsed = RecordsSchema.safeParse(stored.baseline);
    if (!parsed.success) return unreadable;
    candidate = parsed.data;
  } else if (stored.legacy.unreadable) {
    return unreadable;
  } else if (stored.legacy.data) {
    if (profileDiff(stored.legacy.data.profile, profile).length) {
      return {
        previous: null,
        note:
          `first scan with these settings since the upgrade to version 2026.12.18.2: the latest scan by an older version (${stored.legacy.data.scannedAt}) had other settings`,
      };
    }
    candidate = stored.legacy.data;
  }
  if (!candidate) return { previous: null, note: null };
  if (candidate.complete !== true && !compareWithIncomplete) {
    const why = candidate.complete === false
      ? "was incomplete"
      : "comes from an older version that did not record whether it was complete";
    return {
      previous: null,
      note:
        `not compared: the baseline for these settings (${candidate.scannedAt}) ${why}, and compareWithIncomplete is not set`,
    };
  }
  return { previous: candidate, note: null };
}

/**
 * Compare this scan with the previous records of the same target, and work out
 * what to store: this scan's records plus earlier ones that are missing but do
 * not count as removed yet.
 */
export function diff(
  previous: RecordsData | null,
  current: DnsRecord[],
  profile: Profile,
  opts: {
    zoneTransferSucceeded: boolean;
    complete: boolean;
    removeAfterMisses: number;
  },
): { changes: Changes; stored: DnsRecord[] } {
  const none = { added: [], removed: [], pendingRemoval: [], notRechecked: [] };
  if (!previous) {
    return {
      changes: {
        comparedWith: null,
        note: "first scan of this target with these settings",
        ...none,
      },
      stored: current,
    };
  }
  const differs = profileDiff(previous.profile, profile);
  if (differs.length) {
    return {
      changes: {
        comparedWith: null,
        note: `not compared: the last scan (${previous.scannedAt}) differs in ${
          differs.join(", ")
        }`,
        ...none,
      },
      stored: current,
    };
  }
  const now = new Set(current.map((r) => r.key));
  const removed: string[] = [];
  const pendingRemoval: string[] = [];
  const notRechecked: string[] = [];
  const carried: DnsRecord[] = [];
  for (const r of previous.records) {
    if (now.has(r.key)) continue;
    const couldConfirm = opts.complete &&
      (r.via === "query" || opts.zoneTransferSucceeded);
    if (!couldConfirm) {
      notRechecked.push(r.key);
      carried.push({ ...r, stale: true });
      continue;
    }
    const missedScans = r.missedScans + 1;
    if (missedScans >= opts.removeAfterMisses) {
      removed.push(r.key);
    } else {
      pendingRemoval.push(r.key);
      carried.push({ ...r, stale: true, missedScans });
    }
  }
  const before = new Set(previous.records.map((r) => r.key));
  return {
    changes: {
      comparedWith: previous.scannedAt,
      note: opts.complete
        ? null
        : "dnsrecon logged errors (see errors): missing records were not counted toward removal",
      added: current.filter((r) => !before.has(r.key)).map((r) => r.key),
      removed,
      pendingRemoval,
      notRechecked,
    },
    stored: [...current, ...carried].sort(byIdentity),
  };
}

/**
 * Data-name form of a target. Domains stay as they are (lowercase, no trailing
 * dot). Ranges get a `rvl+` prefix, `:` → `_` and `/` → `+`; no domain can
 * contain `+`, so a range and a domain never share a name.
 */
export function slug(kind: "domain" | "range", target: string): string {
  const t = target.toLowerCase().replace(/\.$/, "");
  return kind === "domain"
    ? t
    : `rvl+${t.replace(/:/g, "_").replace(/\//g, "+")}`;
}

/**
 * A name server as it may be shown and stored: a URL keeps only its scheme and
 * host, since user info, paths and queries can carry account ids.
 */
export function redactNameServer(ns: string): string {
  const m = ns.match(/^([a-z][a-z0-9+.-]*:\/\/)([^/?#]*@)?([^/?#@]*)(.*)$/i);
  if (!m || (!m[2] && (m[4] === "" || m[4] === "/"))) return ns;
  return `${m[1]}${m[3]}/…`;
}

/** Each name server given, split on commas as dnsrecon does. */
export const splitNameServers = (list: string[] | undefined): string[] =>
  (list ?? []).flatMap((ns) => ns.split(",")).map((ns) => ns.trim()).filter(
    Boolean,
  );

async function sha256Text(text: string): Promise<string> {
  const hash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
  );
  return [...hash].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Plain addresses and host names lowercased (URLs kept as they are), deduplicated and sorted. */
export function canonicalNameServers(list: string[]): string[] {
  return [
    ...new Set(list.map((ns) => ns.includes("://") ? ns : ns.toLowerCase())),
  ].sort();
}

/** Name servers as the profile stores them: redacted, plus a short hash when redaction changed them, then canonical. */
export async function profileNameServers(
  list: string[] | undefined,
): Promise<string[]> {
  const out: string[] = [];
  for (const ns of splitNameServers(list)) {
    const shown = redactNameServer(ns);
    out.push(
      shown !== ns ? `${shown} #${(await sha256Text(ns)).slice(0, 12)}` : ns,
    );
  }
  return canonicalNameServers(out);
}

/** Replace every given name server URL in some text with its redacted form. */
export function redactText(text: string, list: string[] | undefined): string {
  let out = text;
  for (const ns of splitNameServers(list)) {
    const shown = redactNameServer(ns);
    if (shown !== ns) out = out.split(ns).join(shown);
  }
  return out;
}

/** Throw if a name server needs a newer dnsrecon than the one installed. */
export function checkNameServers(
  version: string | null,
  nameServers: string[],
): void {
  const [major, minor] = (version ?? "").split(".").map(Number);
  if (version === null || major > 1 || (major === 1 && minor >= 7)) return;
  const unsupported = splitNameServers(nameServers).filter((ns) =>
    !/^https:\/\//i.test(ns) && !parseIP(ns)
  );
  if (unsupported.length) {
    throw new Error(
      `dnsrecon ${version} accepts only IP addresses and https:// name servers; ${
        unsupported.map(redactNameServer).join(", ")
      } need dnsrecon 1.7 or later`,
    );
  }
}

// ---------------------------------------------------------------- running

interface Context {
  repoDir: string;
  globalArgs: GlobalArgs;
  signal?: AbortSignal;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warn: (msg: string, props?: Record<string, unknown>) => void;
  };
  readResource?: (name: string) => Promise<Record<string, unknown> | null>;
  writeResource: (
    spec: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<unknown>;
  createFileWriter: (
    spec: string,
    name: string,
  ) => { writeText: (s: string) => Promise<unknown> };
}

/** Arguments common to every run, from the global arguments. */
export function globalFlags(g: GlobalArgs): string[] {
  const out: string[] = [];
  if (g.nameServers?.length) out.push("-n", g.nameServers.join(","));
  if (g.lifetime !== undefined) out.push("--lifetime", String(g.lifetime));
  if (g.threads !== undefined) out.push("--threads", String(g.threads));
  if (g.tcp) out.push("--tcp");
  if (g.skipNameServerChecks) {
    out.push("--disable_check_recursion", "--disable_check_bindversion");
  }
  return out;
}

async function dnsreconVersion(bin: string): Promise<string | null> {
  try {
    // swamp-quality-ignore deno-command
    const { stdout, stderr } = await new Deno.Command(bin, {
      args: ["-V"],
      stdin: "null",
      stdout: "piped",
      stderr: "piped",
      signal: AbortSignal.timeout(30_000),
    }).output();
    const text = new TextDecoder().decode(stdout) +
      new TextDecoder().decode(stderr);
    return text.match(/version\s+v?(\d+(?:\.\d+)+)/i)?.[1] ?? null;
  } catch (e) {
    if (e instanceof Deno.errors.NotFound) {
      throw new Error(
        `dnsrecon not found at "${bin}". Install dnsrecon 1.7 or later (pip install from https://github.com/darkoperator/dnsrecon) or set the dnsreconPath global argument.`,
      );
    }
    return null;
  }
}

async function sha256File(path: string): Promise<string> {
  const bytes = await Deno.readFile(path);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...hash].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const tail = (log: string) => log.trim().split("\n").slice(-5).join(" / ");

async function run(
  target: string,
  kind: "domain" | "range",
  flags: string[],
  profile: Profile,
  context: Context,
) {
  const g = context.globalArgs ?? {};
  const bin = g.dnsreconPath ?? "dnsrecon";
  const timeoutSeconds = g.timeoutSeconds ?? 900;
  const name = slug(kind, target);
  const dir = await Deno.makeTempDir({ prefix: "swamp-dnsrecon-" });
  try {
    const version = await dnsreconVersion(bin);
    checkNameServers(version, g.nameServers ?? []);

    const jsonPath = join(dir, "out.json");
    const args = [...flags, ...globalFlags(g), "-j", jsonPath];
    const shown = [
      bin,
      ...args.map((a, i) =>
        a === jsonPath
          ? "<out.json>"
          : args[i - 1] === "-n"
          ? splitNameServers([a]).map(redactNameServer).join(",")
          : a
      ),
    ];
    const startedAt = new Date();
    const scannedAt = startedAt.toISOString();
    context.logger.info("Running {command}", { command: shown.join(" ") });

    const signals = [AbortSignal.timeout(timeoutSeconds * 1000)];
    if (context.signal) signals.push(context.signal);
    // swamp-quality-ignore deno-command
    const child = new Deno.Command(bin, {
      args,
      cwd: dir,
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
      signal: AbortSignal.any(signals),
    }).spawn();
    // brt asks whether to go on when the domain has a wildcard record: answer no.
    const stdin = child.stdin.getWriter();
    await stdin.write(new TextEncoder().encode("n\n")).catch(() => {});
    await stdin.close().catch(() => {});
    const result = await child.output();
    const finishedAt = new Date();
    const log = redactText(
      new TextDecoder().decode(result.stdout) +
        new TextDecoder().decode(result.stderr),
      g.nameServers,
    );
    // Written even when the run fails below: the log is what explains the failure.
    const handles: unknown[] = [
      await context.createFileWriter("log", `log-${name}`).writeText(log),
    ];

    if (result.signal) {
      throw new Error(
        `dnsrecon was stopped by ${result.signal} (timeout of ${timeoutSeconds}s, or the run was cancelled)`,
      );
    }
    if (!result.success) {
      throw new Error(`dnsrecon exited with ${result.code}: ${tail(log)}`);
    }
    let rawText: string;
    try {
      rawText = redactText(await Deno.readTextFile(jsonPath), g.nameServers);
    } catch {
      throw new Error(`dnsrecon wrote no JSON output: ${tail(log)}`);
    }
    let parsed: ReturnType<typeof parseOutput>;
    try {
      parsed = parseOutput(
        JSON.parse(rawText),
        scannedAt,
        kind === "domain" ? target : null,
      );
    } catch (e) {
      throw new Error(
        `could not read dnsrecon's JSON output: ${(e as Error).message}`,
      );
    }
    const { records, zoneTransfers, nsRaw } = parsed;
    const { errors, warnings } = logErrors(log);
    const axfrRecords = records.filter((r) => r.zoneServers.length > 0).length;
    const { nameServers, findings } = assess(
      nsRaw,
      zoneTransfers,
      axfrRecords,
      !g.skipNameServerChecks,
    );

    const complete = errors.length === 0;
    const compareWithIncomplete = g.compareWithIncomplete ?? false;
    const baselineName = `baseline-${name}-${await profileKey(profile)}`;
    const read = async (n: string) => (await context.readResource?.(n)) ?? null;
    const legacy = legacyRecords(
      await read(`records-${name}`),
      await read(`scan-${name}`),
    );
    const picked = pickBaseline(
      { baseline: await read(baselineName), legacy },
      profile,
      compareWithIncomplete,
    );
    // Legacy records are about to be overwritten: keep them as the baseline
    // of their own profile, if they would be one.
    let seed: { name: string; data: RecordsData } | null = null;
    if (
      legacy.data && (legacy.data.complete === true || compareWithIncomplete)
    ) {
      const seedName = `baseline-${name}-${await profileKey(
        legacy.data.profile,
      )}`;
      if ((await read(seedName)) == null) {
        seed = { name: seedName, data: legacy.data };
      }
    }
    // What became of legacy records of other settings.
    let legacyNote: string | null = null;
    if (legacy.data && profileDiff(legacy.data.profile, profile).length) {
      if (seed) {
        legacyNote = "it is kept as the baseline for its own settings";
      } else if (legacy.data.complete !== true && !compareWithIncomplete) {
        legacyNote = `it is not kept as a baseline: ${
          legacy.data.complete === false
            ? "it was incomplete"
            : "whether it was complete is unknown"
        }, and compareWithIncomplete is not set`;
      }
    }
    const diffed = diff(picked.previous, records, profile, {
      zoneTransferSucceeded: zoneTransfers.some((z) => z.success),
      complete,
      removeAfterMisses: g.removeAfterMisses ?? 2,
    });
    const keep = diffed.stored;
    const baselineUpdated = complete || compareWithIncomplete;
    const notes = [picked.note ?? diffed.changes.note, legacyNote];
    if (!baselineUpdated) {
      notes.push(
        picked.previous
          ? `this scan is incomplete, so the next scan is compared with the last complete one (${picked.previous.scannedAt})`
          : "this scan is incomplete, so it was not kept as a baseline",
      );
    }
    const changes: ScanData["changes"] = {
      baseline: baselineName,
      baselineUpdated,
      ...diffed.changes,
      note: notes.filter(Boolean).join("; ") || null,
    };

    const countsByType: Record<string, number> = {};
    for (const r of records) {
      countsByType[r.type] = (countsByType[r.type] ?? 0) + 1;
    }

    const recordsData: RecordsData = {
      target,
      kind,
      types: profile.types,
      profile,
      scannedAt,
      complete,
      count: records.length,
      staleCount: keep.length - records.length,
      records: keep,
    };
    const scan: ScanData = {
      target,
      kind,
      types: profile.types,
      dnsreconVersion: version,
      command: shown,
      startedAt: scannedAt,
      finishedAt: finishedAt.toISOString(),
      durationSeconds:
        Math.round((finishedAt.getTime() - startedAt.getTime()) / 100) / 10,
      recordCount: records.length,
      countsByType,
      complete,
      errors,
      warnings,
      nameServers,
      zoneTransfers,
      findings,
      changes,
    };
    // Baselines first: if a later write fails, the legacy records they
    // replace are not yet gone.
    if (seed && !(baselineUpdated && seed.name === baselineName)) {
      handles.push(
        await context.writeResource("baseline", seed.name, seed.data),
      );
    }
    if (baselineUpdated) {
      handles.push(
        await context.writeResource("baseline", baselineName, recordsData),
      );
    }
    handles.push(
      await context.createFileWriter("raw", `raw-${name}`).writeText(rawText),
      await context.writeResource("records", `records-${name}`, recordsData),
      await context.writeResource("scan", `scan-${name}`, scan),
    );

    context.logger.info(
      "{target}: {count} records, {findings} findings, +{added} -{removed} since the baseline",
      {
        target,
        count: records.length,
        findings: findings.length,
        added: changes.added.length,
        removed: changes.removed.length,
      },
    );
    for (const w of warnings) {
      context.logger.warn("dnsrecon skipped something: {warning}", {
        warning: w,
      });
    }
    for (const e of errors) {
      context.logger.warn("dnsrecon error, results may be partial: {error}", {
        error: e,
      });
    }
    for (const f of findings) {
      context.logger.warn("[{severity}] {detail}", {
        severity: f.severity,
        detail: f.detail,
      });
    }
    return { dataHandles: handles };
  } finally {
    await Deno.remove(dir, { recursive: true }).catch(() => {});
  }
}

/** The `@dodgy-cloud/dnsrecon` behavior: `enumerate` a domain, or `reverse` an IP range. */
export const behavior = {
  type: "@dodgy-cloud/dnsrecon",
  version: "2026.12.18.2",
  globalArguments: GlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.18.2",
      description:
        "Adds the optional compareWithIncomplete argument (default false, applied in code); existing arguments are unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    records: {
      description:
        "Every DNS record the last scan of a target found, normalized and deduplicated, plus earlier records that are missing but not yet counted as removed",
      schema: RecordsSchema,
      lifetime: "infinite",
      garbageCollection: 30,
    },
    scan: {
      description:
        "One scan of a target: counts, name server checks, findings, dnsrecon errors, and changes since the baseline",
      schema: ScanSchema,
      lifetime: "infinite",
      garbageCollection: 30,
    },
    baseline: {
      description:
        "The last complete scan of a target with one set of settings (types, name servers, TCP, word list), or with compareWithIncomplete the last scan: what the next scan with the same settings is compared with",
      schema: RecordsSchema,
      lifetime: "infinite",
      garbageCollection: 5,
    },
  },
  files: {
    raw: {
      description: "dnsrecon's JSON output, unchanged",
      contentType: "application/json",
      lifetime: "infinite",
      garbageCollection: 10,
    },
    log: {
      description:
        "dnsrecon's console output (also written when the run fails)",
      contentType: "text/plain",
      lifetime: "30d",
      garbageCollection: 10,
    },
  },
  methods: {
    enumerate: {
      description:
        "Enumerate a domain's DNS with dnsrecon (std by default; also axfr, srv, caa, crt, brt, zonewalk, bing, yand, tld) and record what changed since the last complete scan with the same settings",
      arguments: EnumerateArgsSchema,
      execute: async (args: EnumerateArgs, context: Context) => {
        const domain = args.domain.toLowerCase().replace(/\.$/, "");
        const types = [...new Set(args.types ?? ["std"])].sort();
        const brt = types.includes("brt");
        const flags = ["-d", domain, "-t", types.join(",")];
        let dictionary: Profile["dictionary"] = null;
        if (args.dictionary && brt) {
          const path = isAbsolute(args.dictionary)
            ? args.dictionary
            : resolve(context.repoDir, args.dictionary);
          dictionary = await sha256File(path).catch(() => {
            throw new Error(`dictionary not found or unreadable: ${path}`);
          });
          flags.push("-D", path);
        }
        if (brt) {
          if (args.filterWildcard ?? true) flags.push("-f");
          if (args.continueOnWildcard) flags.push("--iw");
        }
        const g = context.globalArgs ?? {};
        return await run(domain, "domain", flags, {
          kind: "domain",
          types,
          nameServers: await profileNameServers(g.nameServers),
          dictionary,
          filterWildcard: brt ? args.filterWildcard ?? true : null,
          continueOnWildcard: brt ? args.continueOnWildcard ?? false : null,
          tcp: g.tcp ?? false,
        }, context);
      },
    },
    reverse: {
      description:
        "Reverse-resolve (PTR) every address in an IP range with dnsrecon -t rvl",
      arguments: ReverseArgsSchema,
      execute: async (args: ReverseArgs, context: Context) => {
        const range = canonicalRange(args.range.toLowerCase());
        const size = rangeSize(range);
        const limit = args.allowLarge ? RANGE_HARD_LIMIT : RANGE_LIMIT;
        if (size > limit) {
          throw new Error(
            `${range} has ${size} addresses; the limit is ${limit}${
              args.allowLarge
                ? ""
                : " (set allowLarge to sweep up to 1,048,576)"
            }`,
          );
        }
        const g = context.globalArgs ?? {};
        return await run(range, "range", ["-r", range, "-t", "rvl"], {
          kind: "range",
          types: ["rvl"],
          nameServers: await profileNameServers(g.nameServers),
          dictionary: null,
          filterWildcard: null,
          continueOnWildcard: null,
          tcp: g.tcp ?? false,
        }, context);
      },
    },
  },
};
